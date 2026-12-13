#pragma once
#define NOMINMAX
#include <windows.h>
#undef min
#undef max
#include <algorithm>
#include <vector>
#include <string>
#include <cstdint>
#include <cstring>

#include "MyCom.h"
#include "IArchive.h"
#include "StreamUtils.h"
#include "log.h"

struct PfsHeader {
  uint8_t  magic[4];        
  uint32_t fileCount;
  uint32_t nameTableSize;
  uint32_t reserved;
};

struct PfsEntry {
  uint64_t offset;         
  uint64_t size;
  uint32_t nameOffset;      
  uint32_t reserved;
};

static_assert(sizeof(PfsHeader) == 0x10, "PfsHeader size");
static_assert(sizeof(PfsEntry) == 0x18, "PfsEntry size");

static const uint32_t kNspMaxFiles = 0x10000;
static const uint32_t kNspMaxNameTable = 0x1000000;

static inline HRESULT NspCopy(ISequentialInStream* in, ISequentialOutStream* out,
                              uint64_t size, IProgress* progress, uint64_t done) {
  std::vector<Byte> chunk(1 << 20);
  while (size) {
    size_t n = (size_t)std::min<uint64_t>(size, chunk.size());
    RINOK(ReadStream_FALSE(in, chunk.data(), n));
    if (out) RINOK(WriteStream(out, chunk.data(), n));
    size -= n;
    done += n;
    RINOK(progress->SetCompleted(&done));   
  }
  return S_OK;
}

class NSPHandler {
public:
  struct FileInfo {
    std::string path;
    uint64_t offset = 0;
    uint64_t size = 0;
  };

  std::vector<FileInfo> items;
  uint64_t archiveSize = 0;   
  CMyComPtr<IInStream> m_stream;

  void Close() {
    items.clear();
    archiveSize = 0;
    m_stream.Release();
  }

  HRESULT Open(IInStream* stream) {
    Close();
    m_stream = stream;

    uint64_t fileSize = 0;
    RINOK(stream->Seek(0, STREAM_SEEK_END, &fileSize));
    if (fileSize < sizeof(PfsHeader)) return S_FALSE;

    PfsHeader hdr;
    RINOK(ReadAt(0, &hdr, sizeof(hdr)));
    if (memcmp(hdr.magic, "PFS0", 4) != 0) return S_FALSE;
    if (hdr.fileCount > kNspMaxFiles || hdr.nameTableSize > kNspMaxNameTable) return S_FALSE;

    const size_t entryBytes = (size_t)hdr.fileCount * sizeof(PfsEntry);
    const uint64_t dataStart = sizeof(PfsHeader) + (uint64_t)entryBytes + hdr.nameTableSize;
    if (dataStart > fileSize) return S_FALSE;

    std::vector<PfsEntry> entries(hdr.fileCount);
    if (entryBytes) RINOK(ReadAt(sizeof(PfsHeader), entries.data(), entryBytes));

    std::vector<char> names(hdr.nameTableSize);
    if (!names.empty()) RINOK(ReadAt(sizeof(PfsHeader) + entryBytes, names.data(), names.size()));

    const uint64_t dataSize = fileSize - dataStart;
    archiveSize = dataStart;

    for (const PfsEntry& e : entries) {
      if (e.nameOffset >= names.size()) return S_FALSE;
      if (e.offset > dataSize || e.size > dataSize - e.offset) return S_FALSE;

      const char* name = names.data() + e.nameOffset;
      FileInfo fi;
      fi.path = SafeName(std::string(name, strnlen(name, names.size() - e.nameOffset)));
      fi.offset = dataStart + e.offset;
      fi.size = e.size;
      archiveSize = std::max<uint64_t>(archiveSize, fi.offset + fi.size);
      items.push_back(fi);
    }
    logDebug(L"NSP: loaded " + std::to_wstring(items.size()) + L" items");
    return S_OK;
  }

  HRESULT ExtractFile(size_t index, ISequentialOutStream* out,
                      IProgress* progress, uint64_t done) {
    if (index >= items.size() || !m_stream) return E_FAIL;
    const FileInfo& it = items[index];
    RINOK(m_stream->Seek(it.offset, STREAM_SEEK_SET, nullptr));
    return NspCopy(m_stream, out, it.size, progress, done);
  }

  static std::string SafeName(std::string s) {
    for (char& c : s)
      if (c == '/' || c == '\\' || c == ':') c = '_';
    if (s.empty() || s == "." || s == "..") s = "_";
    return s;
  }

private:
  HRESULT ReadAt(uint64_t off, void* buf, size_t size) {
    RINOK(m_stream->Seek(off, STREAM_SEEK_SET, nullptr));
    return ReadStream_FALSE(m_stream, buf, size);
  }
};

class NSPWriter {
public:
  struct Item {
    std::string name;
    uint64_t size = 0;
    uint32_t updateIndex = 0;       // index in the update callback
    uint32_t srcIndex = 0;          // index in the opened archive
    bool fromArchive = false;
  };
  std::vector<Item> items;

  HRESULT BuildHeader(std::vector<Byte>& out) const {
    if (items.size() > kNspMaxFiles) return E_INVALIDARG;

    uint64_t namesLen = 0;
    for (const auto& it : items) namesLen += it.name.size() + 1;
    if (namesLen > kNspMaxNameTable - 0x20) return E_INVALIDARG;

    const size_t tableStart = sizeof(PfsHeader) + items.size() * sizeof(PfsEntry);
    const size_t total = (tableStart + (size_t)namesLen + 0x1F) & ~(size_t)0x1F;
    out.assign(total, 0);

    PfsHeader hdr{};
    memcpy(hdr.magic, "PFS0", 4);
    hdr.fileCount = (uint32_t)items.size();
    hdr.nameTableSize = (uint32_t)(total - tableStart);
    memcpy(out.data(), &hdr, sizeof(hdr));

    uint64_t dataOff = 0;
    uint32_t nameOff = 0;
    for (size_t i = 0; i < items.size(); i++) {
      PfsEntry e{};
      e.offset = dataOff;
      e.size = items[i].size;
      e.nameOffset = nameOff;
      memcpy(&out[sizeof(PfsHeader) + i * sizeof(PfsEntry)], &e, sizeof(e));
      memcpy(&out[tableStart + nameOff], items[i].name.c_str(), items[i].name.size() + 1);
      dataOff += items[i].size;
      nameOff += (uint32_t)items[i].name.size() + 1;
    }
    return S_OK;
  }
};
