#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <string>
#include "ps3/PS3_PKG_Crypto.h"
#include "common/log.h"

#define PKG_MAGIC_VITA      0x7F504B47
#define PKG_EXT_MAGIC_VITA  0x7F657874

#define VITA_PKG_HEADER_SIZE      0xC0
#define VITA_PKG_EXT_HEADER_SIZE  0x40
#define VITA_PKG_ITEM_SIZE        0x20

enum VITA_META_TYPE : uint32_t {
  VITA_META_DRM_TYPE = 0x01,
  VITA_META_CONTENT_TYPE = 0x02,
  VITA_META_PACKAGE_FLAGS = 0x03,
  VITA_META_INDEX_TABLE = 0x0D,   
  VITA_META_SFO = 0x0E,           
};

enum VITA_CONTENT_TYPE : uint32_t {
  VITA_CONTENT_GAME = 0x15,
  VITA_CONTENT_DLC = 0x16,
};

enum VITA_ITEM_TYPE : uint32_t {
  VITA_ITEM_DIR = 4,
  VITA_ITEM_PFS_DIR = 18,
};

static const uint8_t VITA_KEY_TYPE2[16] = { 0xE3, 0x1A, 0x70, 0xC9, 0xCE, 0x1D, 0xD7, 0x2B, 0xF3, 0xC0, 0x62, 0x29, 0x63, 0xF2, 0xEC, 0xCB }; // Vita
static const uint8_t VITA_KEY_TYPE3[16] = { 0x42, 0x3A, 0xCA, 0x3A, 0x2B, 0xD5, 0x64, 0x9F, 0x96, 0x86, 0xAB, 0xAD, 0x6F, 0xD8, 0x80, 0x1F }; // Vita LiveArea
static const uint8_t VITA_KEY_TYPE4[16] = { 0xAF, 0x07, 0xFD, 0x59, 0x65, 0x25, 0x27, 0xBA, 0xF1, 0x33, 0x89, 0x66, 0x8B, 0x17, 0xD9, 0xEA }; // PSM

static inline uint16_t VitaBE16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t VitaBE32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t VitaBE64(const uint8_t* p) {
  return ((uint64_t)VitaBE32(p) << 32) | (uint64_t)VitaBE32(p + 4);
}

struct PKG_HEADER_VITA {
  uint32_t magic = 0;
  uint16_t revision = 0;
  uint16_t type = 0;
  uint32_t info_offset = 0;  
  uint32_t info_count = 0;    
  uint32_t header_size = 0;
  uint32_t item_count = 0;
  uint64_t total_size = 0;
  uint64_t data_offset = 0;
  uint64_t data_size = 0;
  char     content_id[0x31] = {};
  uint8_t  digest[0x10] = {};
  uint8_t  pkg_data_iv[0x10] = {};

  uint32_t ext_data_type = 0;
  uint32_t ext_data_type2 = 0; 
  uint64_t ext_pkg_data_size = 0;
};

struct PKG_METADATA_VITA {
  uint32_t drm_type = 0;
  uint32_t content_type = 0;
  uint32_t package_flags = 0;
  uint32_t index_table_offset = 0; 
  uint32_t index_table_size = 0;
  uint32_t sfo_offset = 0;         
  uint32_t sfo_size = 0;
  bool     has_index_table = false;
};

class VitaPKGHandler {
private:
  PKG_HEADER_VITA   header = {};
  PKG_METADATA_VITA meta = {};
  uint8_t           ctrKey[16] = {};
  bool              parsed = false;


  static std::wstring Widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }

  static HRESULT ReadExact(IInStream* stream, uint64_t absOffset, void* buf, size_t size) {
    RINOK(stream->Seek((Int64)absOffset, STREAM_SEEK_SET, nullptr));
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < size) {
      UInt32 chunk = (UInt32)std::min<size_t>(size - done, 0x40000000u);
      UInt32 read = 0;
      RINOK(stream->Read(p + done, chunk, &read));
      if (read == 0) return E_FAIL; 
      done += read;
    }
    return S_OK;
  }

  HRESULT ReadAndDecryptBlock(IInStream* stream, uint64_t absOffset, size_t size, std::vector<uint8_t>& buf) {
    if (absOffset < header.data_offset) return E_FAIL;
    buf.resize(size);
    if (size == 0) return S_OK;
    RINOK(ReadExact(stream, absOffset, buf.data(), size));
    DecryptData(buf.data(), size, absOffset - header.data_offset);
    return S_OK;
  }

  static void AddToCounter(uint8_t ctr[16], uint64_t add) {
    uint64_t carry = add;
    for (int i = 15; i >= 0 && carry; i--) {
      uint64_t sum = (uint64_t)ctr[i] + (carry & 0xFF);
      ctr[i] = (uint8_t)(sum & 0xFF);
      carry = (carry >> 8) + (sum >> 8);
    }
  }

  void DecryptData(uint8_t* data, size_t size, uint64_t relativeOffset) const {
    PS3Crypto::AES128 aes(ctrKey);
    uint8_t ctr[16], ks[16];
    memcpy(ctr, header.pkg_data_iv, 16);
    AddToCounter(ctr, relativeOffset >> 4);   
    size_t skip = (size_t)(relativeOffset & 15);
    size_t i = 0;
    while (i < size) {
      memcpy(ks, ctr, 16);
      aes.EncryptBlock(ks);                   
      size_t n = std::min<size_t>(16 - skip, size - i);
      for (size_t j = 0; j < n; j++) data[i + j] ^= ks[skip + j];
      i += n;
      skip = 0;
      AddToCounter(ctr, 1);
    }
  }

  static std::string CleanPath(std::string path) {
    std::replace(path.begin(), path.end(), '\\', '/');
    std::string out;
    size_t i = 0;
    while (i <= path.size()) {
      size_t j = path.find('/', i);
      if (j == std::string::npos) j = path.size();
      std::string part = path.substr(i, j - i);
      if (part == "..") part = "__";
      if (!part.empty() && part != ".") {
        if (!out.empty()) out += '/';
        out += part;
      }
      i = j + 1;
    }
    return out;
  }

public:
  struct FileInfo {
    uint64_t  offset = 0;   
    uint64_t  size = 0;
    uint32_t  flags = 0;
    uint32_t  type = 0;
    std::string path;
    bool      isFolder = false;
    bool      isRaw = false; 
    int64_t   fileTime1 = 0;
    int64_t   fileTime2 = 0;
    int64_t   fileTime3 = 0;
  };

  HRESULT ParseHeader(IInStream* stream) {
    parsed = false;
    header = PKG_HEADER_VITA();
    meta = PKG_METADATA_VITA();

    uint8_t raw[VITA_PKG_HEADER_SIZE + VITA_PKG_EXT_HEADER_SIZE];
    HRESULT hr = ReadExact(stream, 0, raw, sizeof(raw));
    if (hr != S_OK) {
      logDebug(L"Vita PKG: failed to read header\n");
      return E_FAIL;
    }

    header.magic = VitaBE32(raw + 0x00);
    if (header.magic != PKG_MAGIC_VITA) {
      logDebug(L"Vita PKG: invalid magic\n");
      return E_FAIL;
    }

    header.revision = VitaBE16(raw + 0x04);
    header.type = VitaBE16(raw + 0x06);
    header.info_offset = VitaBE32(raw + 0x08);
    header.info_count = VitaBE32(raw + 0x0C);
    header.header_size = VitaBE32(raw + 0x10);
    header.item_count = VitaBE32(raw + 0x14);
    header.total_size = VitaBE64(raw + 0x18);
    header.data_offset = VitaBE64(raw + 0x20);
    header.data_size = VitaBE64(raw + 0x28);
    memcpy(header.content_id, raw + 0x30, 0x30);
    header.content_id[0x30] = '\0';
    memcpy(header.digest, raw + 0x60, 0x10);
    memcpy(header.pkg_data_iv, raw + 0x70, 0x10);

    const uint8_t* ext = raw + VITA_PKG_HEADER_SIZE;
    if (VitaBE32(ext) != PKG_EXT_MAGIC_VITA) {
      logDebug(L"Vita PKG: no extended header (not a Vita package?)\n");
      return E_FAIL;
    }
    header.ext_data_type = VitaBE32(ext + 0x14);
    header.ext_pkg_data_size = VitaBE64(ext + 0x18);
    header.ext_data_type2 = VitaBE32(ext + 0x24);

    const uint8_t* baseKey = nullptr;
    switch (header.ext_data_type2 & 7) {
    case 2: baseKey = VITA_KEY_TYPE2; break;
    case 3: baseKey = VITA_KEY_TYPE3; break;
    case 4: baseKey = VITA_KEY_TYPE4; break;
    default:
      logDebug(L"Vita PKG: unsupported key type " + std::to_wstring(header.ext_data_type2 & 7) + L"\n");
      return E_FAIL;
    }
    {
      uint8_t block[16];
      memcpy(block, header.pkg_data_iv, 16);
      PS3Crypto::AES128 kdf(baseKey);
      kdf.EncryptBlock(block);                
      memcpy(ctrKey, block, 16);
    }

    if (header.item_count == 0 || header.item_count > 1000000) {
      logDebug(L"Vita PKG: invalid item_count " + std::to_wstring(header.item_count) + L"\n");
      return E_FAIL;
    }
    if (header.data_offset < sizeof(raw) || header.data_size == 0 ||
      header.data_offset + header.data_size < header.data_offset) {
      logDebug(L"Vita PKG: invalid data_offset / data_size\n");
      return E_FAIL;
    }
    if (header.info_offset < sizeof(raw) || header.info_offset >= header.data_offset ||
      header.data_offset - header.info_offset > 0x1000000 ||
      header.info_count == 0 || header.info_count > 4096) {
      logDebug(L"Vita PKG: invalid metadata table\n");
      return E_FAIL;
    }

    size_t metaLen = (size_t)(header.data_offset - header.info_offset);
    std::vector<uint8_t> mb(metaLen);
    hr = ReadExact(stream, header.info_offset, mb.data(), metaLen);
    if (hr != S_OK) {
      logDebug(L"Vita PKG: failed to read metadata\n");
      return E_FAIL;
    }

    size_t pos = 0;
    for (uint32_t i = 0; i < header.info_count; i++) {
      if (pos + 8 > metaLen) break;
      uint32_t type = VitaBE32(&mb[pos]);
      uint32_t size = VitaBE32(&mb[pos + 4]);
      pos += 8;
      if (size > metaLen - pos) break;
      const uint8_t* d = &mb[pos];

      switch (type) {
      case VITA_META_DRM_TYPE:      if (size >= 4) meta.drm_type = VitaBE32(d); break;
      case VITA_META_CONTENT_TYPE:  if (size >= 4) meta.content_type = VitaBE32(d); break;
      case VITA_META_PACKAGE_FLAGS: if (size >= 4) meta.package_flags = VitaBE32(d); break;
      case VITA_META_INDEX_TABLE:
        if (size >= 8) {
          meta.index_table_offset = VitaBE32(d);
          meta.index_table_size = VitaBE32(d + 4);
          meta.has_index_table = true;
        }
        break;
      case VITA_META_SFO:
        if (size >= 8) {
          meta.sfo_offset = VitaBE32(d);
          meta.sfo_size = VitaBE32(d + 4);
        }
        break;
      default:
        break; 
      }
      pos += size;
    }

    if (!meta.has_index_table || meta.index_table_size < (uint64_t)header.item_count * VITA_PKG_ITEM_SIZE ||
      (uint64_t)meta.index_table_offset + meta.index_table_size > header.data_size) {
      logDebug(L"Vita PKG: missing or invalid file index table\n");
      return E_FAIL;
    }

    logDebug(L"Vita PKG: " + Widen(ContentId()) + L", items=" + std::to_wstring(header.item_count) +
      L", content_type=" + std::to_wstring(meta.content_type) +
      L", key_type=" + std::to_wstring(header.ext_data_type2 & 7) + L"\n");

    parsed = true;
    return S_OK;
  }

  HRESULT ParseFileTable(IInStream* stream, std::vector<FileInfo>& items, bool addPackageBins = false) {
    if (!parsed) return E_FAIL;

    const uint64_t tableAbs = header.data_offset + meta.index_table_offset;
    const size_t   tableSize = meta.index_table_size;

    std::vector<uint8_t> table;
    HRESULT hr = ReadAndDecryptBlock(stream, tableAbs, tableSize, table);
    if (FAILED(hr)) {
      logDebug(L"Vita PKG: failed to read/decrypt the file index table\n");
      return hr;
    }

    for (uint32_t i = 0; i < header.item_count; i++) {
      const uint8_t* p = table.data() + (size_t)i * VITA_PKG_ITEM_SIZE;

      uint32_t nameOff = VitaBE32(p + 0x00); // relative to data_offset
      uint32_t nameLen = VitaBE32(p + 0x04);
      uint64_t dataOff = VitaBE64(p + 0x08); // relative to data_offset
      uint64_t dataSz = VitaBE64(p + 0x10);
      uint32_t flags = VitaBE32(p + 0x18);

      FileInfo fi;
      fi.flags = flags;
      fi.type = flags & 0x1F;
      fi.isFolder = (fi.type == VITA_ITEM_DIR || fi.type == VITA_ITEM_PFS_DIR);
      fi.size = dataSz;
      fi.offset = header.data_offset + dataOff;

      std::string name;
      if (nameLen > 0 && nameLen <= 4096) {
        if (nameOff >= meta.index_table_offset &&
          (uint64_t)(nameOff - meta.index_table_offset) + nameLen <= tableSize) {
          const char* np = reinterpret_cast<const char*>(table.data() + (nameOff - meta.index_table_offset));
          name.assign(np, nameLen);
        }
        else if ((uint64_t)nameOff + nameLen <= header.data_size) {
          std::vector<uint8_t> nb;
          if (ReadAndDecryptBlock(stream, header.data_offset + nameOff, nameLen, nb) == S_OK)
            name.assign(reinterpret_cast<const char*>(nb.data()), nameLen);
        }
      }
      size_t nul = name.find('\0');
      if (nul != std::string::npos) name.resize(nul);
      name = CleanPath(name);
      if (name.empty()) name = "file_" + std::to_string(i);
      fi.path = name;

      if (!fi.isFolder && (dataOff > header.data_size || dataSz > header.data_size - dataOff)) {
        logDebug(L"Vita PKG: item out of range: " + Widen(fi.path) + L"\n");
        fi.size = 0; 
        fi.offset = header.data_offset;
      }

      items.push_back(std::move(fi));
    }

    if (addPackageBins) {
      FileInfo head;
      head.path = "sce_sys/package/head.bin";
      head.offset = 0;
      head.size = header.data_offset + meta.index_table_size;
      head.isRaw = true;
      items.push_back(std::move(head));

      uint64_t tailOff = header.data_offset + header.data_size;
      if (header.total_size > tailOff) {
        FileInfo tail;
        tail.path = "sce_sys/package/tail.bin";
        tail.offset = tailOff;
        tail.size = header.total_size - tailOff;
        tail.isRaw = true;
        items.push_back(std::move(tail));
      }
    }

    return S_OK;
  }

  HRESULT ExtractFileToStream(IInStream* inStream, const FileInfo& fi, ISequentialOutStream* outStream) {
    if (!parsed) return E_FAIL;
    if (fi.isFolder || fi.size == 0) return S_OK;

    if (!fi.isRaw) {
      if (fi.offset < header.data_offset ||
        fi.offset - header.data_offset > header.data_size ||
        fi.size > header.data_size - (fi.offset - header.data_offset))
        return E_FAIL;
    }

    const size_t CHUNK_SIZE = 2 * 1024 * 1024;
    std::vector<uint8_t> buffer;
    buffer.reserve(CHUNK_SIZE);

    uint64_t remaining = fi.size;
    uint64_t currentOffset = fi.offset;

    while (remaining > 0) {
      size_t toRead = (size_t)std::min<uint64_t>(CHUNK_SIZE, remaining);
      buffer.resize(toRead);

      RINOK(ReadExact(inStream, currentOffset, buffer.data(), toRead));

      if (!fi.isRaw)
        DecryptData(buffer.data(), toRead, currentOffset - header.data_offset);

      size_t sent = 0;
      while (sent < toRead) {
        UInt32 written = 0;
        RINOK(outStream->Write(buffer.data() + sent, (UInt32)(toRead - sent), &written));
        if (written == 0) return E_FAIL;
        sent += written;
      }

      remaining -= toRead;
      currentOffset += toRead;
    }

    return S_OK;
  }

  const PKG_HEADER_VITA& GetHeader() const { return header; }
  const PKG_METADATA_VITA& GetMetadata() const { return meta; }
  bool IsEncrypted() const { return true; }

  std::string ContentId() const { return std::string(header.content_id); }

  std::string TitleId() const {
    std::string c = ContentId();
    return c.length() >= 16 ? c.substr(7, 9) : std::string();
  }

  bool IsDLC() const { return meta.content_type == VITA_CONTENT_DLC; }
  bool IsGame() const { return meta.content_type == VITA_CONTENT_GAME; }

  std::string ContentTypeName() const {
    switch (meta.content_type) {
    case VITA_CONTENT_GAME: return "PS Vita Game";
    case VITA_CONTENT_DLC:  return "PS Vita DLC";
    default: {
      char buf[32];
      snprintf(buf, sizeof(buf), "Content type 0x%X", meta.content_type);
      return buf;
    }
    }
  }
};

class PSVITAVPKWriter
{
public:
  inline UInt32 Crc32Update(UInt32 crc, const Byte* p, size_t n)
  {
    static UInt32 table[256];
    static bool init = false;
    if (!init) {
      for (UInt32 i = 0; i < 256; i++) {
        UInt32 c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        table[i] = c;
      }
      init = true;
    }
    for (size_t i = 0; i < n; i++) crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc;
  }

  void Put16(std::vector<Byte>& v, UInt16 x) { v.push_back((Byte)x); v.push_back((Byte)(x >> 8)); }
  void Put32(std::vector<Byte>& v, UInt32 x) { Put16(v, (UInt16)x); Put16(v, (UInt16)(x >> 16)); }

  struct OutPos {
    ISequentialOutStream* s;
    UInt64 pos = 0;
    HRESULT Write(const void* d, size_t n) {
      if (!n) return S_OK;
      RINOK(WriteStream(s, d, n));
      pos += n;
      return S_OK;
    }
    HRESULT Write(const std::vector<Byte>& v) { return Write(v.data(), v.size()); }
  };

  std::string DetectRoot(const std::vector<std::string>& paths, const std::vector<bool>& isDir)
  {
    std::string root;
    bool markerFound = false;
    for (size_t i = 0; i < paths.size(); i++) {
      const std::string& p = paths[i];
      size_t s = p.find('/');
      if (s == std::string::npos) {
        if (!isDir[i]) return "";               
        if (root.empty()) root = p;
        else if (root != p) return "";
        continue;
      }
      std::string first = p.substr(0, s);
      if (root.empty()) root = first;
      else if (root != first) return "";
      std::string rest = p.substr(s + 1);
      if (rest == "eboot.bin" || rest == "sce_sys" || rest.compare(0, 8, "sce_sys/") == 0)
        markerFound = true;
    }
    return markerFound ? root : "";
  }

  void GetDosTime(IArchiveUpdateCallback* cb, UInt32 i, UInt16& t, UInt16& d)
  {
    t = 0; d = 0x21; // 1980-01-01
    NWindows::NCOM::CPropVariant p;
    if (cb->GetProperty(i, kpidMTime, &p) == S_OK && p.vt == VT_FILETIME) {
      FILETIME lft; WORD dd = 0, dt = 0;
      if (FileTimeToLocalFileTime(&p.filetime, &lft) && FileTimeToDosDateTime(&lft, &dd, &dt)) {
        d = dd; t = dt;
      }
    }
  }

  HRESULT Write(ISequentialOutStream* outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
  {
    std::vector<std::string> paths(numItems);
    std::vector<bool> isDir(numItems, false);
    std::vector<UInt64> sizes(numItems, 0);

    for (UInt32 i = 0; i < numItems; i++) {
      NWindows::NCOM::CPropVariant prop;
      RINOK(callback->GetProperty(i, kpidPath, &prop));
      if (prop.vt != VT_BSTR) return E_INVALIDARG;
      UString w = prop.bstrVal;
      AString u8 = UnicodeStringToMultiByte(w, CP_UTF8);
      std::string p = u8.Ptr();
      std::replace(p.begin(), p.end(), '\\', '/');
      while (!p.empty() && p[0] == '/') p.erase(0, 1);
      paths[i] = p;
      prop.Clear();

      RINOK(callback->GetProperty(i, kpidIsDir, &prop));
      isDir[i] = (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE);
      prop.Clear();

      if (!isDir[i]) {
        RINOK(callback->GetProperty(i, kpidSize, &prop));
        if (prop.vt == VT_UI8) sizes[i] = prop.uhVal.QuadPart;
        prop.Clear();
      }
    }

    std::string root = DetectRoot(paths, isDir);
    if (!root.empty()) {
      logDebug(L"VPK: stripping root folder: " + std::wstring(root.begin(), root.end()));
      for (auto& p : paths) {
        if (p.size() > root.size() && p.compare(0, root.size(), root) == 0 && p[root.size()] == '/')
          p = p.substr(root.size() + 1);
        else if (p == root) p.clear();
      }
    }

    UInt64 total = 0;
    UInt32 fileCount = 0;
    bool hasSfo = false, hasEboot = false;
    for (UInt32 i = 0; i < numItems; i++) {
      if (isDir[i] || paths[i].empty()) continue;
      total += sizes[i];
      fileCount++;
      std::string lower = paths[i];
      std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
      if (lower == "sce_sys/param.sfo") hasSfo = true;
      if (lower == "eboot.bin") hasEboot = true;
    }
    if (fileCount > 0xFFFF) return E_FAIL;
    if (!hasSfo)   logDebug(L"VPK: WARNING - sce_sys/param.sfo missing, VPK will not install");
    if (!hasEboot) logDebug(L"VPK: WARNING - eboot.bin missing, VPK will not install");
    RINOK(callback->SetTotal(total));

    struct Entry { std::string name; UInt32 crc; UInt32 size; UInt32 offset; UInt16 dt, dd; };
    std::vector<Entry> entries;
    OutPos out; out.s = outStream;
    std::vector<Byte> buf(1 << 20);
    UInt64 completed = 0;

    for (UInt32 i = 0; i < numItems; i++) {
      if (isDir[i] || paths[i].empty()) continue;   

      CMyComPtr<ISequentialInStream> in;
      RINOK(callback->GetStream(i, &in));

      Entry e;
      e.name = paths[i];
      if (out.pos > 0xFFFFFFFFull) return E_FAIL;   
      e.offset = (UInt32)out.pos;
      GetDosTime(callback, i, e.dt, e.dd);

      std::vector<Byte> h;
      Put32(h, 0x04034B50); Put16(h, 20); Put16(h, 0x0808); Put16(h, 0);
      Put16(h, e.dt); Put16(h, e.dd);
      Put32(h, 0); Put32(h, 0); Put32(h, 0);
      Put16(h, (UInt16)e.name.size()); Put16(h, 0);
      h.insert(h.end(), e.name.begin(), e.name.end());
      RINOK(out.Write(h));

      UInt32 crc = 0xFFFFFFFF;
      UInt64 fileBytes = 0;
      if (in) {
        for (;;) {
          size_t n = buf.size();
          RINOK(ReadStream(in, buf.data(), &n));
          if (n == 0) break;
          crc = Crc32Update(crc, buf.data(), n);
          RINOK(out.Write(buf.data(), n));
          fileBytes += n;
          completed += n;
          RINOK(callback->SetCompleted(&completed));
        }
      }
      if (fileBytes > 0xFFFFFFFFull) return E_FAIL;
      e.crc = ~crc;
      e.size = (UInt32)fileBytes;

      std::vector<Byte> dd;
      Put32(dd, 0x08074B50); Put32(dd, e.crc); Put32(dd, e.size); Put32(dd, e.size);
      RINOK(out.Write(dd));

      entries.push_back(e);
      in.Release();
      RINOK(callback->SetOperationResult(NArchive::NUpdate::NOperationResult::kOK));
    }

    if (out.pos > 0xFFFFFFFFull) return E_FAIL;
    UInt32 cdStart = (UInt32)out.pos;
    for (const auto& e : entries) {
      std::vector<Byte> c;
      Put32(c, 0x02014B50); Put16(c, 20); Put16(c, 20); Put16(c, 0x0808); Put16(c, 0);
      Put16(c, e.dt); Put16(c, e.dd);
      Put32(c, e.crc); Put32(c, e.size); Put32(c, e.size);
      Put16(c, (UInt16)e.name.size()); Put16(c, 0); Put16(c, 0);
      Put16(c, 0); Put16(c, 0); Put32(c, 0);
      Put32(c, e.offset);
      c.insert(c.end(), e.name.begin(), e.name.end());
      RINOK(out.Write(c));
    }
    UInt32 cdSize = (UInt32)(out.pos - cdStart);

    std::vector<Byte> end;
    Put32(end, 0x06054B50); Put16(end, 0); Put16(end, 0);
    Put16(end, (UInt16)entries.size()); Put16(end, (UInt16)entries.size());
    Put32(end, cdSize); Put32(end, cdStart); Put16(end, 0);
    RINOK(out.Write(end));

    logDebug(L"VPK: written " + std::to_wstring(entries.size()) + L" files");
    return S_OK;
  }
};