#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <stdexcept>
#include "ps4_keys.h"
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#endif

namespace Ps4 {
  using Bytes = std::vector<uint8_t>;
  inline void Check(bool ok, const char* what) { if (!ok) throw std::runtime_error(what); }

#ifdef _WIN32
#define PS4_NT(x) Check((x) >= 0, "CNG call failed: " #x)

  inline BCRYPT_ALG_HANDLE OpenAlg(LPCWSTR id, ULONG flags = 0, const wchar_t* mode = nullptr) {
    BCRYPT_ALG_HANDLE a = nullptr;
    PS4_NT(BCryptOpenAlgorithmProvider(&a, id, nullptr, flags));
    if (mode) PS4_NT(BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)mode, (ULONG)((wcslen(mode) + 1) * sizeof(wchar_t)), 0));
    return a;
  }

  inline BCRYPT_ALG_HANDLE ShaAlg() { static BCRYPT_ALG_HANDLE a = OpenAlg(BCRYPT_SHA256_ALGORITHM); return a; }
  inline BCRYPT_ALG_HANDLE HmacAlg() { static BCRYPT_ALG_HANDLE a = OpenAlg(BCRYPT_SHA256_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG); return a; }
  inline BCRYPT_ALG_HANDLE CbcAlg() { static BCRYPT_ALG_HANDLE a = OpenAlg(BCRYPT_AES_ALGORITHM, 0, BCRYPT_CHAIN_MODE_CBC); return a; }
  inline BCRYPT_ALG_HANDLE EcbAlg() { static BCRYPT_ALG_HANDLE a = OpenAlg(BCRYPT_AES_ALGORITHM, 0, BCRYPT_CHAIN_MODE_ECB); return a; }
  inline BCRYPT_ALG_HANDLE RsaAlg() { static BCRYPT_ALG_HANDLE a = OpenAlg(BCRYPT_RSA_ALGORITHM); return a; }

  class Sha256 {
    BCRYPT_HASH_HANDLE h = nullptr;
  public:
    Sha256() { PS4_NT(BCryptCreateHash(ShaAlg(), &h, nullptr, 0, nullptr, 0, 0)); }
    ~Sha256() { if (h) BCryptDestroyHash(h); }
    Sha256(const Sha256&) = delete;
    void add(const void* p, size_t n) { PS4_NT(BCryptHashData(h, (PUCHAR)p, (ULONG)n, 0)); }
    Bytes finish() { Bytes o(32); PS4_NT(BCryptFinishHash(h, o.data(), 32, 0)); return o; }
  };

  inline Bytes Hmac(const Bytes& key, const void* p, size_t n) {
    Bytes o(32);
    BCRYPT_HASH_HANDLE h = nullptr;
    PS4_NT(BCryptCreateHash(HmacAlg(), &h, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0));
    NTSTATUS st = BCryptHashData(h, (PUCHAR)p, (ULONG)n, 0);
    if (st >= 0) st = BCryptFinishHash(h, o.data(), 32, 0);
    BCryptDestroyHash(h); PS4_NT(st);
    return o;
  }

  class Aes {
    BCRYPT_KEY_HANDLE k = nullptr;
  public:
    Aes(const uint8_t* key, bool cbc) {
      PS4_NT(BCryptGenerateSymmetricKey(cbc ? CbcAlg() : EcbAlg(),
        &k, nullptr, 0, (PUCHAR)key, 16, 0));
    }
    ~Aes() { if (k) BCryptDestroyKey(k); }
    Aes(const Aes&) = delete;
    void encrypt(uint8_t* data, size_t n, const uint8_t* iv = nullptr) {
      uint8_t v[16]; if (iv) memcpy(v, iv, 16);
      ULONG done = 0;
      PS4_NT(BCryptEncrypt(k, data, (ULONG)n, nullptr, iv ? v : nullptr, iv ? 16 : 0, data, (ULONG)n, &done, 0));
    }

    void decrypt(uint8_t* data, size_t n) {   
      ULONG done = 0;
      PS4_NT(BCryptDecrypt(k, data, (ULONG)n, nullptr, nullptr, 0, data, (ULONG)n, &done, 0));
    }
  };

  inline Bytes RsaKeyBlob(const uint8_t* mod, const uint8_t* p, const uint8_t* q) {
    BCRYPT_RSAKEY_BLOB h = { p ? (ULONG)BCRYPT_RSAPRIVATE_MAGIC : (ULONG)BCRYPT_RSAPUBLIC_MAGIC,
      2048, 3, 256, p ? 128u : 0u, p ? 128u : 0u };
    Bytes b((const uint8_t*)&h, (const uint8_t*)&h + sizeof(h));
    const uint8_t e[3] = { 1, 0, 1 };
    b.insert(b.end(), e, e + 3); b.insert(b.end(), mod, mod + 256);
    if (p) { b.insert(b.end(), p, p + 128); b.insert(b.end(), q, q + 128); }
    return b;
  }

  inline Bytes RsaRaw(const uint8_t* mod, const Bytes& in) {
    Bytes blob = RsaKeyBlob(mod, nullptr, nullptr), out(256);
    BCRYPT_KEY_HANDLE k = nullptr; ULONG done = 0;
    PS4_NT(BCryptImportKeyPair(RsaAlg(), nullptr, BCRYPT_RSAPUBLIC_BLOB, &k, blob.data(), (ULONG)blob.size(), 0));
    NTSTATUS s = BCryptEncrypt(k, (PUCHAR)in.data(), 256, nullptr, nullptr, 0, out.data(), 256, &done, BCRYPT_PAD_NONE);
    BCryptDestroyKey(k); PS4_NT(s);
    return out;
  }

  inline Bytes RifSign(const Bytes& hash) {
    Bytes blob = RsaKeyBlob(Ps4Keys::RifModulus, Ps4Keys::RifP, Ps4Keys::RifQ), out(256);
    BCRYPT_KEY_HANDLE k = nullptr; ULONG done = 0;
    PS4_NT(BCryptImportKeyPair(RsaAlg(), nullptr, BCRYPT_RSAPRIVATE_BLOB, &k, blob.data(), (ULONG)blob.size(), 0));
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    NTSTATUS s = BCryptSignHash(k, &pad, (PUCHAR)hash.data(), 32, out.data(), 256, &done, BCRYPT_PAD_PKCS1);
    BCryptDestroyKey(k); PS4_NT(s);
    return out;
  }
#else

  class Sha256 {
    EVP_MD_CTX* c = EVP_MD_CTX_new();
  public:
    Sha256() { EVP_DigestInit_ex(c, EVP_sha256(), nullptr); }
    ~Sha256() { EVP_MD_CTX_free(c); }
    Sha256(const Sha256&) = delete;
    void add(const void* p, size_t n) { EVP_DigestUpdate(c, p, n); }
    Bytes finish() { Bytes o(32); EVP_DigestFinal_ex(c, o.data(), nullptr); return o; }
  };

  inline Bytes Hmac(const Bytes& key, const void* p, size_t n) {
    Bytes o(32); unsigned len = 32;
    HMAC(EVP_sha256(), key.data(), (int)key.size(), (const uint8_t*)p, n, o.data(), &len);
    return o;
  }

  class Aes {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new(); uint8_t k[16]; bool cbc;
  public:
    Aes(const uint8_t* key, bool isCbc) : cbc(isCbc) { memcpy(k, key, 16); }
    ~Aes() { EVP_CIPHER_CTX_free(c); }
    Aes(const Aes&) = delete;
    void encrypt(uint8_t* data, size_t n, const uint8_t* iv = nullptr) {
      int len = 0;
      EVP_EncryptInit_ex(c, cbc ? EVP_aes_128_cbc() : EVP_aes_128_ecb(), nullptr, k, iv);
      EVP_CIPHER_CTX_set_padding(c, 0);
      EVP_EncryptUpdate(c, data, &len, data, (int)n);
    }
  };

  inline Bytes ModExp(const uint8_t* mod, const Bytes& in, const BIGNUM* e) {
    BN_CTX* ctx = BN_CTX_new(); BIGNUM* n = BN_bin2bn(mod, 256, nullptr), * m = BN_bin2bn(in.data(), 256, nullptr), * r = BN_new();
    BN_mod_exp(r, m, e, n, ctx);
    Bytes out(256); BN_bn2binpad(r, out.data(), 256);
    BN_free(n); BN_free(m); BN_free(r); BN_CTX_free(ctx);
    return out;
  }

  inline Bytes RsaRaw(const uint8_t* mod, const Bytes& in) {
    BIGNUM* e = BN_new(); BN_set_word(e, 65537); Bytes o = ModExp(mod, in, e); BN_free(e); return o;
  }

  inline Bytes RifSign(const Bytes& hash) {
    static const uint8_t der[19] = { 0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 };
    Bytes em(256, 0xFF); em[0] = 0; em[1] = 1; em[256 - 52] = 0;
    memcpy(&em[256 - 51], der, 19); memcpy(&em[256 - 32], hash.data(), 32);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* p = BN_bin2bn(Ps4Keys::RifP, 128, nullptr), * q = BN_bin2bn(Ps4Keys::RifQ, 128, nullptr), * phi = BN_new(), * e = BN_new();
    BN_sub_word(p, 1); BN_sub_word(q, 1); BN_mul(phi, p, q, ctx); BN_set_word(e, 65537);
    BIGNUM* d = BN_mod_inverse(nullptr, e, phi, ctx);
    Bytes o = ModExp(Ps4Keys::RifModulus, em, d);
    BN_free(p); BN_free(q); BN_free(phi); BN_free(e); BN_free(d); BN_CTX_free(ctx);
    return o;
  }

#endif

  inline Bytes Hash(const void* p, size_t n) { Sha256 s; s.add(p, n); return s.finish(); }
  inline Bytes Hash(const Bytes& b) { return Hash(b.data(), b.size()); }
  inline void PutBE(uint8_t* p, uint64_t v, int n) { for (int i = 0; i < n; i++) p[i] = uint8_t(v >> (8 * (n - 1 - i))); }
  inline void PutLE(uint8_t* p, uint64_t v, int n) { for (int i = 0; i < n; i++) p[i] = uint8_t(v >> (8 * i)); }

  inline Bytes ComputeKeys(const std::string& contentId, const std::string& passcode, uint32_t index) {
    uint8_t idx[4]; PutBE(idx, index, 4);
    Bytes cid(48, 0); memcpy(cid.data(), contentId.data(), 36);
    Bytes d = Hash(idx, 4), h = Hash(cid);
    d.insert(d.end(), h.begin(), h.end());
    d.insert(d.end(), passcode.begin(), passcode.end());
    return Hash(d);
  }

  inline Bytes PfsKey(const Bytes& ekpfs, const Bytes& seed, uint32_t index) {
    Bytes d(4); PutLE(d.data(), index, 4);
    d.insert(d.end(), seed.begin(), seed.end());
    return Hmac(ekpfs, d.data(), d.size());
  }

  class MersenneTwister {
    uint32_t mt[624]; int i = 624;
  public:
    explicit MersenneTwister(const uint32_t(&seed)[8]) {
      mt[0] = 0x12BD6AA;
      for (int k = 1; k < 624; k++) mt[k] = k + 0x6C078965u * (mt[k - 1] ^ (mt[k - 1] >> 30));
      uint32_t s = 1, j = 0;
      for (int n = 624; n > 0; n--) {
        mt[s] = (mt[s] ^ ((mt[s - 1] ^ (mt[s - 1] >> 30)) * 0x19660Du)) + seed[j] + j;
        s++; j++;
        if (s >= 624) { mt[0] = mt[623]; s = 1; }
        if (j >= 8) j = 0;
      }
      for (int n = 0; n < 623; n++) {
        mt[s] = (mt[s] ^ ((mt[s - 1] ^ (mt[s - 1] >> 30)) * 0x5D588B65u)) - s;
        s++;
        if (s >= 624) { mt[0] = mt[623]; s = 1; }
      }
      mt[0] = 0x80000000u;
    }
    uint32_t next() {
      if (i >= 624) {
        for (int k = 0; k < 624; k++) {
          uint32_t y = (mt[k] & 0x80000000u) | (mt[(k + 1) % 624] & 0x7FFFFFFFu);
          mt[k] = mt[(k + 397) % 624] ^ (y >> 1) ^ ((y & 1) ? 0x9908B0DFu : 0);
        }
        i = 0;
      }
      uint32_t y = mt[i++];
      y ^= y >> 11; y ^= (y << 7) & 0x9D2C5680u; y ^= (y << 15) & 0xEFC60000u; y ^= y >> 18;
      return y;
    }
  };

  inline Bytes RsaEncryptKey(const uint8_t* mod, const Bytes& hash) {
    Bytes buf(mod, mod + 256);
    buf.insert(buf.end(), hash.begin(), hash.begin() + 32);
    Bytes fh = Hash(Hash(buf));
    uint32_t seed[8];
    for (int i = 0; i < 8; i++)
      seed[i] = (uint32_t)fh[4 * i] << 24 | (uint32_t)fh[4 * i + 1] << 16 | (uint32_t)fh[4 * i + 2] << 8 | fh[4 * i + 3];
    MersenneTwister mt(seed);
    Bytes in(256, 0); in[1] = 2;
    memcpy(&in[224], hash.data(), 32);
    for (int k = 2; k < 223;) {
      uint8_t src[48];
      for (int i = 0; i < 12; i++) PutBE(src + 4 * i, mt.next(), 4);
      for (uint8_t r : Hash(src, 48)) { if (k >= 223) break; if (r) in[k++] = r; }
    }
    return RsaRaw(mod, in);
    return RsaRaw(mod, in);
  }
}