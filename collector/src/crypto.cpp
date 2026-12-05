#include "collector.hpp"

// ---------- crypto primitives ----------

bool bcrypt_hash(const wchar_t* alg, const Bytes& data, const Bytes& key, Bytes& out) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, alg, nullptr, key.empty() ? 0 : BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(st)) return false;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    st = BCryptCreateHash(hAlg, &hHash, nullptr, 0, key.empty() ? nullptr : (PUCHAR)key.data(),
                          (ULONG)key.size(), 0);
    if (!BCRYPT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }
    st = BCryptHashData(hHash, (PUCHAR)(data.empty() ? nullptr : data.data()), (ULONG)data.size(), 0);
    DWORD size = 0, copied = 0;
    if (BCRYPT_SUCCESS(st)) st = BCryptGetProperty(hHash, BCRYPT_HASH_LENGTH, (PUCHAR)&size, sizeof(size), &copied, 0);
    if (BCRYPT_SUCCESS(st)) {
        out.assign(size, 0);
        st = BCryptFinishHash(hHash, out.data(), size, 0);
    }
    if (!BCRYPT_SUCCESS(st)) out.clear();
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return BCRYPT_SUCCESS(st);
}

Bytes sha1(const Bytes& d) { Bytes o; bcrypt_hash(BCRYPT_SHA1_ALGORITHM, d, {}, o); return o; }
Bytes sha256(const Bytes& d) { Bytes o; bcrypt_hash(BCRYPT_SHA256_ALGORITHM, d, {}, o); return o; }
Bytes sha512(const Bytes& d) { Bytes o; bcrypt_hash(BCRYPT_SHA512_ALGORITHM, d, {}, o); return o; }
Bytes hmac_sha1(const Bytes& key, const Bytes& d) { Bytes o; bcrypt_hash(BCRYPT_SHA1_ALGORITHM, d, key, o); return o; }

static bool hmac_with_provider(BCRYPT_ALG_HANDLE provider, const Bytes& key, const Bytes& data,
                               uint32_t hlen, Bytes& out) {
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(provider, &hHash, nullptr, 0,
                                         (PUCHAR)(key.empty() ? nullptr : key.data()),
                                         (ULONG)key.size(), 0))) return false;
    bool ok = BCRYPT_SUCCESS(BCryptHashData(hHash,
        (PUCHAR)(data.empty() ? nullptr : data.data()), (ULONG)data.size(), 0));
    Bytes digest;
    if (ok) {
        digest.assign(hlen, 0);
        ok = BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest.data(), hlen, 0));
    }
    BCryptDestroyHash(hHash);
    if (ok) out = std::move(digest);
    else out.clear();
    return ok;
}

Bytes pbkdf2(const Bytes& password, const Bytes& salt, uint32_t iterations, uint32_t length, const wchar_t* prf) {
    Bytes out;
    uint32_t hlen = 0;
    const wchar_t* alg = nullptr;
    if (wcscmp(prf, BCRYPT_SHA1_ALGORITHM) == 0) { hlen = 20; alg = BCRYPT_SHA1_ALGORITHM; }
    else if (wcscmp(prf, BCRYPT_SHA256_ALGORITHM) == 0) { hlen = 32; alg = BCRYPT_SHA256_ALGORITHM; }
    else return out;

    BCRYPT_ALG_HANDLE provider = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, alg, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) return out;
    bool ok = true;
    for (uint32_t block = 1; out.size() < length && ok; ++block) {
        Bytes idx = {(unsigned char)(block >> 24), (unsigned char)(block >> 16), (unsigned char)(block >> 8), (unsigned char)block};
        Bytes msg = salt;
        msg.insert(msg.end(), idx.begin(), idx.end());
        Bytes u;
        if (!hmac_with_provider(provider, password, msg, hlen, u)) { ok = false; break; }
        Bytes t = u;
        Bytes next;
        for (uint32_t i = 1; i < iterations; ++i) {
            if (!hmac_with_provider(provider, password, t, hlen, next)) { ok = false; break; }
            t.swap(next);
            for (size_t k = 0; k < u.size(); ++k) u[k] ^= t[k];
        }
        if (!ok) break;
        size_t take_n = std::min<uint32_t>(hlen, length - (uint32_t)out.size());
        out.insert(out.end(), u.begin(), u.begin() + take_n);
    }
    BCryptCloseAlgorithmProvider(provider, 0);
    if (!ok) out.clear();
    return out;
}

Bytes sym_cbc_decrypt(const wchar_t* alg, const Bytes& key, const Bytes& iv, const Bytes& data) {
    if (key.empty() || data.empty() || data.size() % 16 != 0) {
        if (key.empty() || data.empty()) return {};
    }
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, alg, nullptr, 0))) return {};
    DWORD block = 16;
    BCryptGetProperty(hAlg, BCRYPT_BLOCK_LENGTH, (PUCHAR)&block, sizeof(block), nullptr, 0);
    if (data.empty() || data.size() % block || iv.size() < block) { BCryptCloseAlgorithmProvider(hAlg, 0); return {}; }
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    Bytes out(data.size());
    ULONG done = 0;
    NTSTATUS st = BCryptDecrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), nullptr,
                                (PUCHAR)iv.data(), block, out.data(), (ULONG)out.size(), &done, 0);
    if (!BCRYPT_SUCCESS(st)) out.clear();
    else out.resize(done);
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out;
}

Bytes aes_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& data) {
    return sym_cbc_decrypt(BCRYPT_AES_ALGORITHM, key, iv, data);
}
Bytes des3_cbc_decrypt(const Bytes& key, const Bytes& iv, const Bytes& data) {
    return sym_cbc_decrypt(BCRYPT_3DES_ALGORITHM, key, iv, data);
}

Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct_tag, const Bytes& aad) {
    if (key.size() != 32 || ct_tag.size() < 16 || nonce.size() != 12) return {};
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0))) return {};
    if (!BCRYPT_SUCCESS(BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                          (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    size_t ctlen = ct_tag.size() - 16;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce.data();
    info.cbNonce = (ULONG)nonce.size();
    info.pbAuthData = (PUCHAR)(aad.empty() ? nullptr : aad.data());
    info.cbAuthData = (ULONG)aad.size();
    info.pbTag = (PUCHAR)(ct_tag.data() + ctlen);
    info.cbTag = 16;
    Bytes out(ctlen);
    ULONG done = 0;
    NTSTATUS st = BCryptDecrypt(hKey, (PUCHAR)ct_tag.data(), (ULONG)ctlen, &info, nullptr, 0,
                                out.data(), (ULONG)out.size(), &done, 0);
    if (!BCRYPT_SUCCESS(st)) out.clear();
    else out.resize(done);
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out;
}

// ChaCha20-Poly1305 (RFC 8439), used for ABE flag 2 envelopes.
uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

void chacha20_block(const Bytes& key, uint32_t counter, const Bytes& nonce, Bytes& out) {
    uint32_t st[16];
    static const uint32_t constants[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 4; ++i) st[i] = constants[i];
    for (int i = 0; i < 8; ++i) st[4 + i] = (uint32_t)key[4 * i] | ((uint32_t)key[4 * i + 1] << 8) | ((uint32_t)key[4 * i + 2] << 16) | ((uint32_t)key[4 * i + 3] << 24);
    st[12] = counter;
    for (int i = 0; i < 3; ++i) st[13 + i] = (uint32_t)nonce[4 * i] | ((uint32_t)nonce[4 * i + 1] << 8) | ((uint32_t)nonce[4 * i + 2] << 16) | ((uint32_t)nonce[4 * i + 3] << 24);
    uint32_t x[16];
    std::copy(st, st + 16, x);
    auto qr = [&](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    out.assign(64, 0);
    for (int i = 0; i < 16; ++i) {
        uint32_t v = x[i] + st[i];
        out[4 * i] = (unsigned char)v;
        out[4 * i + 1] = (unsigned char)(v >> 8);
        out[4 * i + 2] = (unsigned char)(v >> 16);
        out[4 * i + 3] = (unsigned char)(v >> 24);
    }
}

Bytes chacha20_xor(const Bytes& key, const Bytes& nonce, const Bytes& data) {
    Bytes out(data.size());
    Bytes block;
    uint32_t counter = 1;
    for (size_t off = 0; off < data.size(); off += 64, ++counter) {
        chacha20_block(key, counter, nonce, block);
        for (size_t i = 0; i < block.size() && off + i < data.size(); ++i) out[off + i] = data[off + i] ^ block[i];
    }
    return out;
}

void poly1305_mul(uint32_t r[5], uint32_t h[5], uint32_t out[5]) {
    uint64_t d[5]{};
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 5; ++j) d[i + j] += (uint64_t)r[i] * h[j];
    uint64_t c = d[0] >> 26; d[0] &= 0x3FFFFFF;
    d[1] += c; c = d[1] >> 26; d[1] &= 0x3FFFFFF;
    d[2] += c; c = d[2] >> 26; d[2] &= 0x3FFFFFF;
    d[3] += c; c = d[3] >> 26; d[3] &= 0x3FFFFFF;
    d[4] += c; c = d[4] >> 26; d[4] &= 0x3FFFFFF;
    d[0] += c * 5; c = d[0] >> 26; d[0] &= 0x3FFFFFF;
    d[1] += c; c = d[1] >> 26; d[1] &= 0x3FFFFFF;
    d[2] += c;
    for (int i = 0; i < 5; ++i) out[i] = (uint32_t)d[i];
}

uint32_t load32le(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void poly_normalize(uint32_t h[5]) {
    uint32_t c = h[1] >> 26; h[1] &= 0x3FFFFFF; h[2] += c;
    c = h[2] >> 26; h[2] &= 0x3FFFFFF; h[3] += c;
    c = h[3] >> 26; h[3] &= 0x3FFFFFF; h[4] += c;
    c = h[4] >> 26; h[4] &= 0x3FFFFFF; h[0] += c * 5;
    c = h[0] >> 26; h[0] &= 0x3FFFFFF; h[1] += c;
}

void poly_setbit(Bytes& a, size_t bit) { a[bit / 8] |= (unsigned char)(1u << (bit % 8)); }

Bytes poly1305(const Bytes& msg, const Bytes& key) {
    uint32_t r[5], h[5] = {};
    r[0] = load32le(key.data()) & 0x3FFFFFF;
    r[1] = (load32le(key.data() + 3) >> 2) & 0x3FFFF03;
    r[2] = (load32le(key.data() + 6) >> 4) & 0x3FFC0FF;
    r[3] = (load32le(key.data() + 9) >> 6) & 0x3F03FFF;
    r[4] = (load32le(key.data() + 12) >> 8) & 0x00FFFFF;
    size_t off = 0;
    std::array<unsigned char, 17> block{};
    while (off < msg.size()) {
        block.fill(0);
        size_t n = std::min<size_t>(16, msg.size() - off);
        std::copy(msg.begin() + off, msg.begin() + off + n, block.begin());
        block[n] = 1;
        uint32_t g[5];
        g[0] = load32le(block.data()) & 0x3FFFFFF;
        g[1] = (load32le(block.data() + 3) >> 2) & 0x3FFFF03;
        g[2] = (load32le(block.data() + 6) >> 4) & 0x3FFC0FF;
        g[3] = (load32le(block.data() + 9) >> 6) & 0x3F03FFF;
        g[4] = (load32le(block.data() + 12) >> 8) & 0x00FFFFF;
        if (n == 16) g[4] |= 1u << 24;
        for (int i = 0; i < 5; ++i) h[i] += g[i];
        uint32_t d[5];
        poly1305_mul(r, h, d);
        poly_normalize(d);
        std::copy(d, d + 5, h);
        off += n;
    }
    poly_normalize(h);
    // acc = h (130-bit), subtract 5 modulo 2^130, then add s.
    Bytes acc(17, 0);
    for (int i = 0; i < 5; ++i)
        for (int bit = 0; bit < 26; ++bit)
            if (h[i] & (1u << bit)) poly_setbit(acc, i * 26 + bit);
    bool acc_is_small = true;
    for (int i = 1; i < 17; ++i) if (acc[i]) { acc_is_small = false; break; }
    if (acc_is_small && acc[0] < 5) poly_setbit(acc, 130);
    int borrow = 0;
    for (int i = 0; i < 17; ++i) {
        int sub = (i == 0 ? 5 : 0) + borrow;
        if (acc[i] < sub) { acc[i] = (unsigned char)(acc[i] - sub + 256); borrow = 1; }
        else { acc[i] = (unsigned char)(acc[i] - sub); borrow = 0; }
    }
    int carry = 0;
    for (int i = 0; i < 16; ++i) {
        int v = acc[i] + key[16 + i] + carry;
        acc[i] = (unsigned char)v;
        carry = v >> 8;
    }
    return Bytes(acc.begin(), acc.begin() + 16);
}

Bytes chacha20poly1305_decrypt(const Bytes& key, const Bytes& nonce, const Bytes& ct, const Bytes& tag) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16) return {};
    Bytes block;
    chacha20_block(key, 0, nonce, block);
    Bytes expected = poly1305(ct, Bytes(block.begin(), block.begin() + 32));
    unsigned char diff = 0;
    for (size_t i = 0; i < 16; ++i) diff |= (unsigned char)(expected[i] ^ tag[i]);
    if (diff) return {};
    return chacha20_xor(key, nonce, ct);
}
