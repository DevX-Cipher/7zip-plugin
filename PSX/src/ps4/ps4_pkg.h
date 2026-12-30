#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>
#include <algorithm>
#include <string>

#include "ps4_pkg_writer.h"
#include "ps4_pfs.h"

#define PKG_MAGIC_PS4 0x7F434E54  

enum PS4_PKG_ENTRY_TYPES {
  PS4_PKG_ENTRY_TYPE_DIGEST_TABLE = 0x0001,
  PS4_PKG_ENTRY_TYPE_0x800 = 0x0010,
  PS4_PKG_ENTRY_TYPE_0x200 = 0x0020,
  PS4_PKG_ENTRY_TYPE_0x180 = 0x0080,
  PS4_PKG_ENTRY_TYPE_META_TABLE = 0x0100,
  PS4_PKG_ENTRY_TYPE_NAME_TABLE = 0x0200,
  PS4_PKG_ENTRY_TYPE_LICENSE = 0x0400,
  PS4_PKG_ENTRY_TYPE_FILE1 = 0x1000,
  PS4_PKG_ENTRY_TYPE_FILE2 = 0x1200
};

#pragma pack(push, 1)
struct PKG_HEADER_PS4 {
  uint32_t magic;                          // 0x00
  uint32_t type;                           // 0x04
  uint32_t unk_0x08;                       // 0x08
  uint32_t unk_0x0C;                       // 0x0C
  uint16_t unk1_entries_num;               // 0x10
  uint16_t table_entries_num;              // 0x12
  uint16_t system_entries_num;             // 0x14
  uint16_t unk2_entries_num;               // 0x16
  uint32_t file_table_offset;              // 0x18
  uint32_t main_entries_data_size;         // 0x1C
  uint32_t unk_0x20;                       // 0x20
  uint32_t body_offset;                    // 0x24
  uint32_t unk_0x28;                       // 0x28
  uint32_t body_size;                      // 0x2C
  uint8_t  unk_0x30[0x10];                 // 0x30
  uint8_t  content_id[0x30];               // 0x40
  uint32_t unk_0x70;                       // 0x70
  uint32_t unk_0x74;                       // 0x74
  uint32_t unk_0x78;                       // 0x78
  uint32_t unk_0x7C;                       // 0x7C
  uint32_t date;                           // 0x80
  uint32_t time;                           // 0x84
  uint32_t unk_0x88;                       // 0x88
  uint32_t unk_0x8C;                       // 0x8C
  uint8_t  unk_0x90[0x70];                 // 0x90
  uint8_t  main_entries1_digest[0x20];     // 0x100
  uint8_t  main_entries2_digest[0x20];     // 0x120
  uint8_t  digest_table_digest[0x20];      // 0x140
  uint8_t  body_digest[0x20];              // 0x160
};

struct PKG_CONTENT_HEADER_PS4 {
  uint32_t unk_0x400;                      // 0x400
  uint32_t unk_0x404;                      // 0x404
  uint32_t unk_0x408;                      // 0x408
  uint32_t unk_0x40C;                      // 0x40C
  uint32_t unk_0x410;                      // 0x410
  uint32_t content_offset;                 // 0x414
  uint32_t unk_0x418;                      // 0x418
  uint32_t content_size;                   // 0x41C
  uint32_t unk_0x420;                      // 0x420
  uint32_t unk_0x424;                      // 0x424
  uint32_t unk_0x428;                      // 0x428
  uint32_t unk_0x42C;                      // 0x42C
  uint32_t unk_0x430;                      // 0x430
  uint32_t unk_0x434;                      // 0x434
  uint32_t unk_0x438;                      // 0x438
  uint32_t unk_0x43C;                      // 0x43C
  uint8_t  content_digest[0x20];           // 0x440
  uint8_t  content_one_block_digest[0x20]; // 0x460
};

struct PKG_TABLE_ENTRY_PS4 {
  uint32_t type;
  uint32_t unk1;
  uint32_t flags1;
  uint32_t flags2;
  uint32_t offset;
  uint32_t size;
  uint32_t unk2;
  uint32_t unk3;
};
#pragma pack(pop)

class PS4PKGHandler {
private:
  PKG_HEADER_PS4 header = {};
  PKG_CONTENT_HEADER_PS4 contentHeader = {};

  uint32_t SwapEndian32(uint32_t v) { return _byteswap_ulong(v); }
  uint64_t SwapEndian64(uint64_t v) { return _byteswap_uint64(v); }
  uint16_t SwapEndian16(uint16_t v) { return _byteswap_ushort(v); }

  const char* GetEntryName(uint32_t type) {
    switch (type) {
    case 0x0400: return "license.dat";
    case 0x0401: return "license.info";
    case 0x0402: return "nptitle.dat";
    case 0x0403: return "npbind.dat";
    case 0x0404: return "selfinfo.dat";
    case 0x0406: return "imageinfo.dat";
    case 0x0409: return "psreserved.dat";
    case 0x1000: return "param.sfo";
    case 0x1001: return "playgo-chunk.dat";
    case 0x1002: return "playgo-chunk.sha";
    case 0x1003: return "playgo-manifest.xml";
    case 0x1004: return "pronunciation.xml";
    case 0x1005: return "pronunciation.sig";
    case 0x1006: return "pic1.png";
    case 0x1008: return "app/playgo-chunk.dat";
    case 0x1009: return "app/playgo-chunk.sha";
    case 0x100A: return "app/playgo-manifest.xml";
    case 0x100B: return "shareparam.json";
    case 0x1200: return "icon0.png";
    case 0x1220: return "pic0.png";
    case 0x1240: return "snd0.at9";
    case 0x1260: return "changeinfo/changeinfo.xml";
    case 0x1280: return "icon0.dds";
    case 0x12A0: return "pic0.dds";
    case 0x12C0: return "pic1.dds";
    case 0x1400: return "trophy/trophy00.trp";
    default: return nullptr;
    }
  }

public:
  struct FileInfo {
    uint64_t  offset = 0;
    uint64_t  size = 0;
    uint32_t  flags = 0;
    uint32_t  type = 0;
    std::string path;
    std::vector<uint8_t> fileData;
    bool      isFolder = false;
    bool      encrypted = false;
    uint8_t   dataKey[16] = {};
    uint8_t   tweakKey[16] = {};
    PS4Pfs::Reader read;
    std::shared_ptr<PS4Pfs::Source> source;
    int64_t   fileTime1 = 0;
    int64_t   fileTime2 = 0;
    int64_t   fileTime3 = 0;
  };

  HRESULT ParseHeader(IInStream* stream) {
    static_assert(sizeof(PKG_HEADER_PS4) == 0x180, "bad header layout");
    static_assert(sizeof(PKG_CONTENT_HEADER_PS4) == 0x80, "bad content header layout");

    RINOK(stream->Seek(0, STREAM_SEEK_SET, nullptr));
    RINOK(ReadStream_FAIL(stream, &header, sizeof(header)));
    if (SwapEndian32(header.magic) != PKG_MAGIC_PS4) return E_FAIL;

    RINOK(stream->Seek(0x400, STREAM_SEEK_SET, nullptr));
    RINOK(ReadStream_FAIL(stream, &contentHeader, sizeof(contentHeader)));

    for (uint16_t* v : { &header.unk1_entries_num, &header.table_entries_num,
                         &header.system_entries_num, &header.unk2_entries_num })
      *v = SwapEndian16(*v);

    for (uint32_t* v : {
        &header.magic, &header.type, &header.unk_0x08, &header.unk_0x0C,
        &header.file_table_offset, &header.main_entries_data_size,
        &header.unk_0x20, &header.body_offset, &header.unk_0x28, &header.body_size,
        &header.unk_0x70, &header.unk_0x74, &header.unk_0x78, &header.unk_0x7C,
        &header.date, &header.time, &header.unk_0x88, &header.unk_0x8C,
        &contentHeader.unk_0x400, &contentHeader.unk_0x404, &contentHeader.unk_0x408,
        &contentHeader.unk_0x40C, &contentHeader.unk_0x410, &contentHeader.content_offset,
        &contentHeader.unk_0x418, &contentHeader.content_size, &contentHeader.unk_0x420,
        &contentHeader.unk_0x424, &contentHeader.unk_0x428, &contentHeader.unk_0x42C,
        &contentHeader.unk_0x430, &contentHeader.unk_0x434, &contentHeader.unk_0x438,
        &contentHeader.unk_0x43C })
        *v = SwapEndian32(*v);

    header.content_id[0x2F] = '\0';
    return S_OK;
  }

  HRESULT ParseFileTable(IInStream* stream, std::vector<FileInfo>& items) {
    RINOK(stream->Seek(header.file_table_offset, STREAM_SEEK_SET, nullptr));
    std::vector<PKG_TABLE_ENTRY_PS4> entries(header.table_entries_num);
    for (auto& e : entries) {
      UInt32 read = 0;
      RINOK(stream->Read(&e, sizeof(e), &read));
      if (read != sizeof(e)) return E_FAIL;
      e.type = SwapEndian32(e.type);
      e.unk1 = SwapEndian32(e.unk1);   
      e.flags1 = SwapEndian32(e.flags1);
      e.offset = SwapEndian32(e.offset);
      e.size = SwapEndian32(e.size);
    }

    std::vector<char> names;
    for (const auto& e : entries) {
      if (e.type != PS4_PKG_ENTRY_TYPE_NAME_TABLE) continue;
      if (e.size > 0x100000) return E_FAIL;
      names.resize(e.size);
      UInt32 read = 0;
      RINOK(stream->Seek(e.offset, STREAM_SEEK_SET, nullptr));
      RINOK(stream->Read(names.data(), e.size, &read));
      if (read != e.size) return E_FAIL;
      break;
    }

    std::string id(reinterpret_cast<const char*>(header.content_id));
    std::string root = id.size() >= 16 ? id.substr(7, 9) : "PS4_PKG";
    if (root.find_first_of("./\\") != std::string::npos) root = "PS4_PKG";
    root += "/";

    for (const auto& e : entries) {
      if (e.type < 0x400) continue;   
      std::string name;
      if (e.unk1 != 0 && e.unk1 < names.size())
        name.assign(&names[e.unk1], strnlen(&names[e.unk1], names.size() - e.unk1));
      if (name.empty()) {
        const char* known = GetEntryName(e.type);
        name = known ? known : "unknown_" + std::to_string(e.type) + ".bin";
      }
      std::replace(name.begin(), name.end(), '\\', '/');
      if (name.find("..") != std::string::npos)
        name = "unsafe_" + std::to_string(e.type) + ".bin";

      wchar_t line[160];
      swprintf_s(line, L"PS4 entry id=0x%04X nameOff=0x%X flags=0x%08X off=0x%X size=%u name=",
        e.type, e.unk1, e.flags1, e.offset, e.size);
      logDebug(line + std::wstring(name.begin(), name.end()));

      FileInfo fi;
      fi.offset = e.offset;
      fi.size = e.size;
      fi.type = e.type;
      fi.flags = e.flags1;
      fi.path = root + "sce_sys/" + name;
      items.push_back(std::move(fi));
    }

    uint64_t pfs[2] = {};   
    UInt32 read = 0;
    RINOK(stream->Seek(0x410, STREAM_SEEK_SET, nullptr));
    RINOK(stream->Read(pfs, sizeof(pfs), &read));
    if (read == sizeof(pfs) && pfs[1] != 0) {
      FileInfo fi;
      fi.offset = SwapEndian64(pfs[0]);
      fi.size = SwapEndian64(pfs[1]);
      fi.path = root + "pfs_image.dat";
      items.push_back(std::move(fi));
      const uint64_t start = SwapEndian64(pfs[0]);
      uint8_t h[0x380] = {};
      UInt32 got = 0;
      RINOK(stream->Seek(start, STREAM_SEEK_SET, nullptr));
      RINOK(stream->Read(h, sizeof(h), &got));

      wchar_t msg[160];
      swprintf_s(msg, L"PFS offset=0x%llX size=0x%llX", start, SwapEndian64(pfs[1]));
      logDebug(msg);

      std::wstring hex = L"PFS header:";
      for (UInt32 i = 0; i < got && i < 0x40; i++) {
        swprintf_s(msg, L" %02X", h[i]);
        hex += msg;
      }
      logDebug(hex);

      if (got == sizeof(h) && (h[0x1C] & 4)) {
        FileInfo& p = items.back();
        bool newCrypt = (contentHeader.unk_0x408 & 0x20000000) != 0;
        p.encrypted = DerivePfsKeys((const char*)header.content_id,
          "00000000000000000000000000000000",
          h + 0x370, newCrypt, p.dataKey, p.tweakKey);
      }
      try {
        const FileInfo img = items.back();
        auto src = std::make_shared<PS4Pfs::Source>();
        src->stream = stream;
        auto files = PS4Pfs::ListGameFiles(PS4Pfs::OuterImage(
          src, img.offset, img.size, img.encrypted, img.dataKey, img.tweakKey));

        items.pop_back();
        std::set<std::string> have;
        for (const auto& it : items) have.insert(it.path);
        for (const auto& f : files) {
          FileInfo g;
          g.path = root + f.path;
          if (have.count(g.path)) continue;
          g.size = f.size;
          g.isFolder = f.dir;
          g.read = f.read;
          g.source = src;
          items.push_back(std::move(g));
        }
      }
      catch (const std::exception& ex) {
        std::string m = ex.what();
        logDebug(L"PFS list failed: " + std::wstring(m.begin(), m.end()));
      }
   
    }
    for (const auto& it : items)
      logDebug(L"ITEM " + std::wstring(it.path.begin(), it.path.end()));
    return S_OK;
  }

  HRESULT ExtractFileData(IInStream* stream, FileInfo& fi) {
    if (fi.isFolder || fi.size == 0) return S_OK;

    fi.fileData.resize(fi.size);
    if (fi.read) {
      fi.source->stream = stream;
      try { fi.read(0, fi.fileData.data(), fi.fileData.size()); }
      catch (const std::exception&) { return E_FAIL; }
      return S_OK;
    }
    UInt32 read = 0;
    RINOK(stream->Seek(fi.offset, STREAM_SEEK_SET, nullptr));
    RINOK(stream->Read(fi.fileData.data(), static_cast<UInt32>(fi.size), &read));
    if (read != fi.size) return E_FAIL;

    return S_OK;
  }

  HRESULT ExtractFileToStream(IInStream* stream, const FileInfo& fi, ISequentialOutStream* out) {
    if (fi.read) {
      fi.source->stream = stream;
      std::vector<uint8_t> b(1 << 20);
      try {
        for (uint64_t at = 0; at < fi.size;) {
          size_t c = static_cast<size_t>(fi.size - at < b.size() ? fi.size - at : b.size());
          fi.read(at, b.data(), c);
          RINOK(WriteStream(out, b.data(), c));
          at += c;
        }
      }
      catch (const std::exception&) { return E_FAIL; }
      return S_OK;
    }

    XtsDecryptor xts;
    if (fi.encrypted && !xts.Init(fi.dataKey, fi.tweakKey)) return E_FAIL;

    RINOK(stream->Seek(fi.offset, STREAM_SEEK_SET, nullptr));
    std::vector<uint8_t> buf(1 << 20);
    for (uint64_t left = fi.size; left > 0;) {
      size_t want = static_cast<size_t>(left < buf.size() ? left : buf.size());
      size_t got = want;
      RINOK(ReadStream(stream, buf.data(), &got));   
      if (got != want) return E_FAIL;

      if (fi.encrypted) {
        const uint64_t pos = fi.size - left;
        for (size_t i = 0; i + 0x1000 <= got; i += 0x1000) {
          const uint64_t sector = (pos + i) / 0x1000;
          if (sector >= 16 && !xts.DecryptSector(buf.data() + i, sector)) return E_FAIL;
        }
      }

      RINOK(WriteStream(out, buf.data(), got));
      left -= got;
    }
    return S_OK;
  }

  const PKG_HEADER_PS4& GetHeader() const { return header; }
  const PKG_CONTENT_HEADER_PS4& GetContentHeader() const { return contentHeader; }
};
