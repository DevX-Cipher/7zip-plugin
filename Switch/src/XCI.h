#pragma once
#include "NSP.h"         
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

struct Hfs0Header {
  uint8_t  magic[4];        
  uint32_t fileCount;
  uint32_t nameTableSize;
  uint32_t reserved;
};

struct Hfs0Entry {
  uint64_t offset;          
  uint64_t size;
  uint32_t nameOffset;
  uint32_t hashedSize;      
  uint64_t reserved;
  uint8_t  hash[0x20];      
};

static_assert(sizeof(Hfs0Header) == 0x10, "Hfs0Header size");
static_assert(sizeof(Hfs0Entry) == 0x40, "Hfs0Entry size");

class XciSha256 {
  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_HASH_HANDLE h = nullptr;
public:
  ~XciSha256() {
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  }
  bool Init() {
    return BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
      BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) >= 0;
  }
  bool Update(Byte* p, size_t n) { return BCryptHashData(h, p, (ULONG)n, 0) >= 0; }
  bool Finish(uint8_t out[0x20]) { return BCryptFinishHash(h, out, 0x20, 0) >= 0; }
};

class XCIHandler {
public:
  struct FileInfo {
    std::string path;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint32_t hashedSize = 0;
    uint8_t  hash[0x20] = {};
    bool isFolder = false;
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

    uint64_t base = 0;
    bool found = false;
    for (uint64_t b : { (uint64_t)0, (uint64_t)0x1000 }) {
      if (fileSize < b + 0x200) continue;
      char magic[4];
      RINOK(ReadAt(b + 0x100, magic, 4));
      if (memcmp(magic, "HEAD", 4) == 0) { base = b; found = true; break; }
    }
    if (!found) return S_FALSE;

    uint64_t rootOff = 0;
    RINOK(ReadAt(base + 0x130, &rootOff, sizeof(rootOff)));
    if (rootOff > fileSize - base) return S_FALSE;

    std::vector<FileInfo> partitions;
    RINOK(ReadHfs0(base + rootOff, fileSize, partitions));

    for (FileInfo& part : partitions) {
      std::vector<FileInfo> files;
      HRESULT hr = ReadHfs0(part.offset, part.offset + part.size, files);
      if (FAILED(hr)) return hr;
      archiveSize = std::max<uint64_t>(archiveSize, part.offset + part.size);

      if (hr != S_OK) { items.push_back(part); continue; }   

      FileInfo folder;
      folder.path = part.path;
      folder.isFolder = true;
      items.push_back(folder);
      for (FileInfo& f : files) {
        f.path = part.path + "/" + f.path;
        items.push_back(f);
      }
    }
    return S_OK;
  }

  HRESULT ExtractFile(size_t index, ISequentialOutStream* out,
    IProgress* progress, uint64_t done, bool& hashOk) {
    hashOk = true;
    if (index >= items.size() || !m_stream) return E_FAIL;
    const FileInfo& it = items[index];
    if (it.isFolder) return S_OK;

    XciSha256 sha;
    uint64_t hashLeft = it.hashedSize;
    if (hashLeft > it.size) { hashOk = false; hashLeft = 0; }
    const bool check = hashLeft != 0;
    if (check && !sha.Init()) return E_FAIL;

    RINOK(m_stream->Seek(it.offset, STREAM_SEEK_SET, nullptr));
    std::vector<Byte> chunk(1 << 20);
    uint64_t left = it.size;
    while (left) {
      size_t n = (size_t)std::min<uint64_t>(left, chunk.size());
      RINOK(ReadStream_FALSE(m_stream, chunk.data(), n));
      if (hashLeft) {
        size_t h = (size_t)std::min<uint64_t>(hashLeft, n);
        if (!sha.Update(chunk.data(), h)) return E_FAIL;
        hashLeft -= h;
      }
      if (out) RINOK(WriteStream(out, chunk.data(), n));
      left -= n;
      done += n;
      RINOK(progress->SetCompleted(&done));
    }

    if (check) {
      uint8_t digest[0x20];
      if (!sha.Finish(digest)) return E_FAIL;
      hashOk = memcmp(digest, it.hash, 0x20) == 0;
    }
    return S_OK;
  }

private:
  HRESULT ReadHfs0(uint64_t start, uint64_t end, std::vector<FileInfo>& out) {
    if (start > end || end - start < sizeof(Hfs0Header)) return S_FALSE;

    Hfs0Header hdr;
    RINOK(ReadAt(start, &hdr, sizeof(hdr)));
    if (memcmp(hdr.magic, "HFS0", 4) != 0) return S_FALSE;
    if (hdr.fileCount > kNspMaxFiles || hdr.nameTableSize > kNspMaxNameTable) return S_FALSE;

    const size_t entryBytes = (size_t)hdr.fileCount * sizeof(Hfs0Entry);
    const uint64_t headerSize = sizeof(Hfs0Header) + (uint64_t)entryBytes + hdr.nameTableSize;
    if (headerSize > end - start) return S_FALSE;

    std::vector<Hfs0Entry> entries(hdr.fileCount);
    if (entryBytes) RINOK(ReadAt(start + sizeof(Hfs0Header), entries.data(), entryBytes));
    std::vector<char> names(hdr.nameTableSize);
    if (!names.empty()) RINOK(ReadAt(start + sizeof(Hfs0Header) + entryBytes, names.data(), names.size()));

    const uint64_t dataStart = start + headerSize;
    const uint64_t dataSize = end - dataStart;
    for (const Hfs0Entry& e : entries) {
      if (e.nameOffset >= names.size()) return S_FALSE;
      if (e.offset > dataSize || e.size > dataSize - e.offset) return S_FALSE;

      const char* name = names.data() + e.nameOffset;
      FileInfo fi;
      fi.path = NSPHandler::SafeName(std::string(name, strnlen(name, names.size() - e.nameOffset)));
      fi.offset = dataStart + e.offset;
      fi.size = e.size;
      fi.hashedSize = e.hashedSize;
      memcpy(fi.hash, e.hash, 0x20);
      out.push_back(fi);
    }
    return S_OK;
  }

  HRESULT ReadAt(uint64_t off, void* buf, size_t size) {
    RINOK(m_stream->Seek(off, STREAM_SEEK_SET, nullptr));
    return ReadStream_FALSE(m_stream, buf, size);
  }
};