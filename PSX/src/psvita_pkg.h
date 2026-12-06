#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <string>
#include "PS3_PKG_Crypto.h"
#include "log.h"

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