#pragma once
#include <map>
#include <memory>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

#include "log.h"
#include "NSP.h"          

typedef std::vector<uint8_t> NcaBytes;

class NcaAes {
  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
public:
  NcaAes() {}
  NcaAes(const NcaAes&) = delete;
  NcaAes& operator=(const NcaAes&) = delete;
  ~NcaAes() {
    if (key) BCryptDestroyKey(key);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  }
  bool Init(const uint8_t* k) {
    return BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) >= 0 &&
      BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                        sizeof(BCRYPT_CHAIN_MODE_ECB), 0) >= 0 &&
      BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, (PUCHAR)k, 16, 0) >= 0;
  }
  bool Encrypt(const uint8_t* in, uint8_t* out, size_t len) {
    ULONG done = 0;
    return BCryptEncrypt(key, (PUCHAR)in, (ULONG)len, nullptr, nullptr, 0, out, (ULONG)len, &done, 0) >= 0;
  }
  bool Decrypt(const uint8_t* in, uint8_t* out, size_t len) {
    ULONG done = 0;
    return BCryptDecrypt(key, (PUCHAR)in, (ULONG)len, nullptr, nullptr, 0, out, (ULONG)len, &done, 0) >= 0;
  }
};

static inline bool NcaXtsDecrypt(const uint8_t key32[32], uint8_t* data, size_t len, uint64_t sector) {
  NcaAes dataKey, tweakKey;
  if (!dataKey.Init(key32) || !tweakKey.Init(key32 + 16)) return false;
  for (size_t pos = 0; pos + 0x200 <= len; pos += 0x200, sector++) {
    uint8_t tweak[16] = {};
    uint64_t s = sector;
    for (int i = 15; i >= 8; i--) { tweak[i] = (uint8_t)s; s >>= 8; }
    if (!tweakKey.Encrypt(tweak, tweak, 16)) return false;
    for (size_t b = 0; b < 0x200; b += 16) {
      uint8_t* p = data + pos + b;
      for (int i = 0; i < 16; i++) p[i] ^= tweak[i];
      if (!dataKey.Decrypt(p, p, 16)) return false;
      for (int i = 0; i < 16; i++) p[i] ^= tweak[i];
      uint8_t carry = tweak[15] >> 7;           
      for (int i = 15; i > 0; i--) tweak[i] = (uint8_t)((tweak[i] << 1) | (tweak[i - 1] >> 7));
      tweak[0] = (uint8_t)((tweak[0] << 1) ^ (carry ? 0x87 : 0));
    }
  }
  return true;
}

class NcaKeys {
  std::map<std::string, NcaBytes> keys;

  static int Hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  }

public:
  void Load(const wchar_t* fileName) {
    wchar_t home[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    std::wstring path = std::wstring(home) + L"\\.switch\\" + fileName;

    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
      logDebug(L"NCA: cannot open %s (error %lu)", path.c_str(), GetLastError());
      return;
    }
    std::string text;
    char buf[4096];
    DWORD got = 0;
    while (text.size() < 0x400000 && ReadFile(f, buf, sizeof(buf), &got, nullptr) && got) text.append(buf, got);
    CloseHandle(f);

    size_t pos = 0;
    while (pos < text.size()) {
      size_t end = text.find('\n', pos);
      if (end == std::string::npos) end = text.size();
      std::string name, value;
      bool afterEquals = false;
      for (size_t i = pos; i < end; i++) {
        char c = text[i];
        if (c == '=' || c == ',') afterEquals = true;
        else if (c != ' ' && c != '\t' && c != '\r')
          (afterEquals ? value : name) += (char)tolower((unsigned char)c);
      }
      pos = end + 1;

      NcaBytes bytes;
      bool ok = !value.empty() && value.size() % 2 == 0;
      for (size_t i = 0; ok && i < value.size(); i += 2) {
        int hi = Hex(value[i]), lo = Hex(value[i + 1]);
        if (hi < 0 || lo < 0) ok = false;
        else bytes.push_back((uint8_t)(hi << 4 | lo));
      }
      if (ok) keys[name] = bytes;
    }
    logDebug(L"NCA: loaded %zu keys from %s", keys.size(), path.c_str());
  }

  const uint8_t* Get(const std::string& name, size_t size) const {
    auto it = keys.find(name);
    return it != keys.end() && it->second.size() == size ? it->second.data() : nullptr;
  }
};

class NCAHandler {
  struct Section {
    uint64_t start = 0, size = 0;       
    bool encrypted = false;
    uint8_t ctrHigh[8] = {};
    std::shared_ptr<NcaAes> aes;
  };

public:
  struct FileInfo {
    std::string path;
    uint64_t offset = 0;                
    uint64_t size = 0;
    int section = -1;
    bool isFolder = false;
  };

  std::vector<FileInfo> items;
  uint64_t archiveSize = 0;
  std::string problem;                  
  CMyComPtr<IInStream> m_stream;

  void Close() {
    items.clear();
    for (auto& s : sections) s = Section();
    archiveSize = 0;
    problem.clear();
    m_stream.Release();
  }

  static bool IsNca(IInStream* stream) {
    NcaKeys keys;
    keys.Load(L"prod.keys");
    uint8_t hdr[0x400];
    const uint8_t* headerKey = keys.Get("header_key", 32);
    if (!headerKey) {
      logDebug(L"NCA IsNca: header_key missing or not 32 bytes");
      return false;
    }
    if (stream->Seek(0, STREAM_SEEK_SET, nullptr) != S_OK ||
      ReadStream_FALSE(stream, hdr, sizeof(hdr)) != S_OK) {
      logDebug(L"NCA IsNca: cannot read header");
      return false;
    }
    if (!NcaXtsDecrypt(headerKey, hdr, sizeof(hdr), 0)) {
      logDebug(L"NCA IsNca: XTS decrypt failed");
      return false;
    }
    bool match = memcmp(hdr + 0x200, "NCA3", 4) == 0 || memcmp(hdr + 0x200, "NCA2", 4) == 0;
    logDebug(match ? L"NCA IsNca: NCA header found"
      : L"NCA IsNca: no magic (not an NCA, or wrong header_key)");
    return match;
  }

  HRESULT Open(IInStream* stream) {
    Close();
    m_stream = stream;
    uint64_t fileSize = 0;
    RINOK(stream->Seek(0, STREAM_SEEK_END, &fileSize));
    if (fileSize < 0xC00) return S_FALSE;

    NcaKeys keys, titleKeys;
    keys.Load(L"prod.keys");
    titleKeys.Load(L"title.keys");
    const uint8_t* headerKey = keys.Get("header_key", 32);
    if (!headerKey) return S_FALSE;

    NcaBytes enc(0xC00);
    RINOK(stream->Seek(0, STREAM_SEEK_SET, nullptr));
    RINOK(ReadStream_FALSE(stream, enc.data(), enc.size()));
    NcaBytes h = enc;
    if (!NcaXtsDecrypt(headerKey, h.data(), h.size(), 0)) return E_FAIL;

    const bool nca2 = memcmp(&h[0x200], "NCA2", 4) == 0;
    if (!nca2 && memcmp(&h[0x200], "NCA3", 4) != 0) return S_FALSE;
    archiveSize = fileSize;
    logDebug(L"NCA Open: size=%llu nca2=%d keyGen=%u/%u kaek=%u",
      fileSize, (int)nca2, h[0x206], h[0x220], h[0x207]);

    int gen = (std::max)(h[0x206], h[0x220]);
    if (gen) gen--;
    char suffix[8];
    static const char hx[] = "0123456789abcdef";
    suffix[0] = '_'; suffix[1] = hx[(gen >> 4) & 15]; suffix[2] = hx[gen & 15]; suffix[3] = 0;

    std::string rights;
    bool hasRights = false;
    for (int i = 0; i < 0x10; i++) {
      uint8_t b = h[0x230 + i];
      rights += hx[b >> 4]; rights += hx[b & 15];
      hasRights |= b != 0;
    }

    uint8_t contentKey[16];
    NcaAes unwrap;
    if (hasRights) {
      std::string kekName = std::string("titlekek") + suffix;
      const uint8_t* kek = keys.Get(kekName, 16);
      const uint8_t* tk = titleKeys.Get(rights, 16);
      if (!kek) return Fail("missing " + kekName + " in prod.keys");
      if (!tk) return Fail("missing title key " + rights + " in title.keys");
      if (!unwrap.Init(kek) || !unwrap.Decrypt(tk, contentKey, 16)) return E_FAIL;
    }
    else {
      static const char* kinds[3] = { "application", "ocean", "system" };
      if (h[0x207] > 2) return Fail("unknown key area index");
      std::string kakName = std::string("key_area_key_") + kinds[h[0x207]] + suffix;
      const uint8_t* kak = keys.Get(kakName, 16);
      if (!kak) return Fail("missing " + kakName + " in prod.keys");
      if (!unwrap.Init(kak) || !unwrap.Decrypt(&h[0x300 + 2 * 16], contentKey, 16)) return E_FAIL;
    }

    logDebug(L"NCA Open: content key unwrapped (%s)", hasRights ? L"title key" : L"key area");
    auto aes = std::make_shared<NcaAes>();
    if (!aes->Init(contentKey)) return E_FAIL;

    for (int i = 0; i < 4; i++) {
      const uint64_t start = (uint64_t)U32(&h[0x240 + i * 0x10]) * 0x200;
      const uint64_t end = (uint64_t)U32(&h[0x244 + i * 0x10]) * 0x200;
      if (!start) continue;
      if (end <= start || end > fileSize) { Fail("a section is outside the file"); continue; }

      NcaBytes fs(&h[0x400 + i * 0x200], &h[0x400 + i * 0x200] + 0x200);
      if (nca2) {                       
        fs.assign(&enc[0x400 + i * 0x200], &enc[0x400 + i * 0x200] + 0x200);
        if (!NcaXtsDecrypt(headerKey, fs.data(), fs.size(), 0)) return E_FAIL;
      }

      Section& s = sections[i];
      s.start = start;
      s.size = end - start;
      s.aes = aes;
      const uint8_t crypt = fs[4];
      if (crypt == 3) s.encrypted = true;               
      else if (crypt != 1) { Fail("a section uses unsupported encryption (patch/update NCA?)"); continue; }
      for (int j = 0; j < 8; j++) s.ctrHigh[j] = fs[0x147 - j];

      const uint8_t fsType = fs[3];
      logDebug(L"NCA section %d: start=0x%llX size=0x%llX hashType=%u crypt=%u",
        i, s.start, s.size, fsType, crypt);
      if (fsType == 2) {
        RINOK(ReadPfs0(i, U64(&fs[0x40]), U64(&fs[0x48])));
      }
      else if (fsType == 3) {
        RINOK(ReadRomFs(i, U64(&fs[0x90]), U64(&fs[0x98])));
      }
      else {
        Fail("a section has an unknown file system");
      }
    }
    return S_OK;
  }

  HRESULT ExtractFile(size_t index, ISequentialOutStream* out, IProgress* progress, uint64_t done) {
    if (index >= items.size() || !m_stream) return E_FAIL;
    const FileInfo& it = items[index];
    if (it.isFolder) return S_OK;

    logDebug(L"NCA Extract: %S (%llu bytes)", it.path.c_str(), it.size);
    NcaBytes chunk(1 << 20);
    uint64_t pos = it.offset, left = it.size;
    while (left) {
      size_t n = (size_t)std::min<uint64_t>(left, chunk.size());
      const HRESULT hr = Read(it.section, pos, chunk.data(), n);
      if (hr != S_OK) {
        logDebug(L"NCA Extract: read failed at 0x%llX, hr=0x%08lX", pos, hr);
        return hr;
      }
      if (out) RINOK(WriteStream(out, chunk.data(), n));
      pos += n;
      left -= n;
      done += n;
      RINOK(progress->SetCompleted(&done));
    }
    return S_OK;
  }

private:
  Section sections[4];

  static uint32_t U32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
  static uint64_t U64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }

  HRESULT Fail(const std::string& why) {
    logDebug("NCA: " + why);
    if (problem.empty()) problem = why;
    return S_OK;
  }

  HRESULT Read(int i, uint64_t off, uint8_t* dst, size_t n) {
    const Section& s = sections[i];
    if (off > s.size || n > s.size - off) return S_FALSE;
    if (!n) return S_OK;

    const size_t skip = (size_t)(off & 15);
    const uint64_t first = s.start + off - skip;
    const size_t len = (skip + n + 15) & ~(size_t)15;
    NcaBytes buf(len);
    RINOK(m_stream->Seek(first, STREAM_SEEK_SET, nullptr));
    RINOK(ReadStream_FALSE(m_stream, buf.data(), len));

    if (s.encrypted) {
      NcaBytes ctr(len);
      uint64_t block = first >> 4;
      for (size_t b = 0; b < len; b += 16, block++) {
        memcpy(&ctr[b], s.ctrHigh, 8);
        uint64_t v = block;
        for (int j = 15; j >= 8; j--) { ctr[b + j] = (uint8_t)v; v >>= 8; }
      }
      if (!s.aes->Encrypt(ctr.data(), ctr.data(), len)) return E_FAIL;
      for (size_t b = 0; b < len; b++) buf[b] ^= ctr[b];
    }
    memcpy(dst, buf.data() + skip, n);
    return S_OK;
  }

  void AddFolder(const std::string& path) {
    FileInfo f;
    f.path = path;
    f.isFolder = true;
    items.push_back(f);
  }

  HRESULT ReadPfs0(int i, uint64_t base, uint64_t size) {
    const uint64_t secSize = sections[i].size;
    if (base > secSize || size > secSize - base || size < sizeof(PfsHeader)) return Fail("bad PFS0 size");

    PfsHeader hdr;
    RINOK(Read(i, base, (uint8_t*)&hdr, sizeof(hdr)));
    if (memcmp(hdr.magic, "PFS0", 4) != 0) return Fail("PFS0 did not decrypt (wrong key?)");
    if (hdr.fileCount > kNspMaxFiles || hdr.nameTableSize > kNspMaxNameTable) return Fail("PFS0 is corrupt");

    const size_t entryBytes = (size_t)hdr.fileCount * sizeof(PfsEntry);
    const uint64_t dataStart = sizeof(PfsHeader) + (uint64_t)entryBytes + hdr.nameTableSize;
    if (dataStart > size) return Fail("PFS0 is corrupt");

    NcaBytes table(entryBytes + hdr.nameTableSize);
    if (!table.empty()) RINOK(Read(i, base + sizeof(PfsHeader), table.data(), table.size()));

    std::vector<FileInfo> files;
    bool isExeFs = false;
    for (uint32_t n = 0; n < hdr.fileCount; n++) {
      PfsEntry e;
      memcpy(&e, &table[n * sizeof(PfsEntry)], sizeof(e));
      if (e.nameOffset >= hdr.nameTableSize || e.offset > size - dataStart ||
          e.size > size - dataStart - e.offset) return Fail("PFS0 is corrupt");
      const char* name = (const char*)table.data() + entryBytes + e.nameOffset;
      FileInfo f;
      f.path = NSPHandler::SafeName(std::string(name, strnlen(name, hdr.nameTableSize - e.nameOffset)));
      f.offset = base + dataStart + e.offset;
      f.size = e.size;
      f.section = i;
      isExeFs |= f.path == "main.npdm";
      files.push_back(f);
    }

    const std::string dir = isExeFs ? "exefs" : "section" + std::to_string(i);
    logDebug(L"NCA PFS0: section %d, %zu files", i, files.size());
    AddFolder(dir);
    for (auto& f : files) { f.path = dir + "/" + f.path; items.push_back(f); }
    return S_OK;
  }

  HRESULT ReadRomFs(int i, uint64_t base, uint64_t size) {
    const uint64_t secSize = sections[i].size;
    if (base > secSize || size > secSize - base || size < 0x50) return Fail("bad RomFS size");

    uint8_t hdr[0x50];
    RINOK(Read(i, base, hdr, sizeof(hdr)));
    if (U64(hdr) != 0x50) return Fail("RomFS did not decrypt (wrong key?)");

    const uint64_t dirOff = U64(hdr + 0x18), dirSize = U64(hdr + 0x20);
    const uint64_t fileOff = U64(hdr + 0x38), fileSize = U64(hdr + 0x40);
    const uint64_t dataOff = U64(hdr + 0x48);
    const uint64_t limit = 0x4000000;            
    if (dirSize > limit || fileSize > limit || dirOff > size || dirSize > size - dirOff ||
        fileOff > size || fileSize > size - fileOff || dataOff > size) return Fail("RomFS is corrupt");

    NcaBytes dirs((size_t)dirSize), files((size_t)fileSize);
    if (dirSize) RINOK(Read(i, base + dirOff, dirs.data(), dirs.size()));
    if (fileSize) RINOK(Read(i, base + fileOff, files.data(), files.size()));

    std::string root = "romfs";
    for (const auto& it : items)
      if (it.path == root) { root += std::to_string(i); break; }
    AddFolder(root);

    size_t budget = dirs.size() / 0x18 + files.size() / 0x20 + 1;
    std::vector<std::pair<uint32_t, std::string>> todo(1, std::make_pair(0u, root));
    while (!todo.empty()) {
      const uint32_t off = todo.back().first;
      const std::string parent = todo.back().second;
      todo.pop_back();
      if ((uint64_t)off + 0x18 > dirs.size()) return Fail("RomFS is corrupt");

      uint32_t child = U32(&dirs[off + 8]);
      uint32_t file = U32(&dirs[off + 12]);

      while (file != 0xFFFFFFFFu) {
        if (!budget-- || (uint64_t)file + 0x20 > files.size()) return Fail("RomFS is corrupt");
        const uint8_t* e = &files[file];
        const uint32_t nameLen = U32(e + 0x1C);
        if (nameLen > files.size() - file - 0x20) return Fail("RomFS is corrupt");
        FileInfo f;
        f.path = parent + "/" + NSPHandler::SafeName(std::string((const char*)e + 0x20, nameLen));
        const uint64_t at = U64(e + 8);
        f.size = U64(e + 16);
        if (at > size - dataOff || f.size > size - dataOff - at) return Fail("RomFS is corrupt");
        f.offset = base + dataOff + at;
        f.section = i;
        items.push_back(f);
        file = U32(e + 4);
      }

      while (child != 0xFFFFFFFFu) {
        if (!budget-- || (uint64_t)child + 0x18 > dirs.size()) return Fail("RomFS is corrupt");
        const uint8_t* e = &dirs[child];
        const uint32_t nameLen = U32(e + 0x14);
        if (nameLen > dirs.size() - child - 0x18) return Fail("RomFS is corrupt");
        const std::string path = parent + "/" + NSPHandler::SafeName(std::string((const char*)e + 0x18, nameLen));
        AddFolder(path);
        todo.push_back(std::make_pair(child, path));
        child = U32(e + 4);
      }
    }
    logDebug(L"NCA RomFS: section %d done, %zu items total", i, items.size());
    return S_OK;
  }
};
