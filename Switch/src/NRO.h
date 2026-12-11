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

struct NroSegment { uint32_t FileOff; uint32_t Size; };

struct NroStart {            
  uint32_t unused;
  uint32_t modOffset;
  uint8_t  Padding[8];
};

struct NroHeader {           
  uint8_t    Magic[4];       
  uint32_t   version;
  uint32_t   size;           
  uint32_t   flags;          
  NroSegment Segments[3];   
  uint32_t   bssSize;
  uint32_t   Unk3;
  uint8_t    BuildId[0x20];
  uint8_t    Padding[0x20];
};

struct NroAssetSection { uint64_t offset; uint64_t size; };

struct NroAssetHeader {      
  uint8_t         magic[4];  
  uint32_t        version;
  NroAssetSection icon;
  NroAssetSection nacp;
  NroAssetSection romfs;
};

static_assert(sizeof(NroStart) == 0x10, "NroStart size");
static_assert(sizeof(NroHeader) == 0x70, "NroHeader size");
static_assert(sizeof(NroAssetHeader) == 0x38, "NroAssetHeader size");

struct NroElf64Ehdr {
  uint8_t  e_ident[16];
  uint16_t e_type, e_machine;
  uint32_t e_version;
  uint64_t e_entry, e_phoff, e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
};
struct NroElf64Phdr {
  uint32_t p_type, p_flags;
  uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};
struct NroElf64Shdr {
  uint32_t sh_name, sh_type;
  uint64_t sh_flags, sh_addr, sh_offset, sh_size;
  uint32_t sh_link, sh_info;
  uint64_t sh_addralign, sh_entsize;
};
struct NroElf64Nhdr { uint32_t n_namesz, n_descsz, n_type; };

enum {
  NRO_PT_LOAD = 1, NRO_SHT_NOTE = 7, NRO_NT_GNU_BUILD_ID = 3, NRO_EM_AARCH64 = 183
};

static const uint32_t kNroMaxImage = 0x40000000;   

static inline uint64_t NroAlign(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

class NroRomFSBuilder {
  struct Dir {
    std::string name; int parent = -1;
    std::vector<int> dirs, files;
    uint32_t metaOff = 0;
  };
  struct File {
    std::string name; int parent = 0;
    std::vector<Byte> data;
    uint32_t metaOff = 0; uint64_t dataOff = 0;
  };
  std::vector<Dir> dirs;
  std::vector<File> files;

  static std::vector<std::string> Split(const std::string& p) {
    std::vector<std::string> out; std::string cur;
    for (char c : p) {
      if (c == '/' || c == '\\') { if (!cur.empty()) out.push_back(cur); cur.clear(); }
      else cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
  }
  static uint32_t HashCount(uint32_t n) {
    if (n < 3) return 3;
    if (n < 19) return n | 1;
    while (n % 2 == 0 || n % 3 == 0 || n % 5 == 0 || n % 7 == 0 ||
      n % 11 == 0 || n % 13 == 0 || n % 17 == 0) n++;
    return n;
  }
  static uint32_t PathHash(uint32_t parent, const std::string& name) {
    uint32_t h = parent ^ 123456789u;
    for (unsigned char c : name) { h = (h >> 5) | (h << 27); h ^= c; }
    return h;
  }
  static void P32(std::vector<Byte>& b, size_t o, uint32_t v) { memcpy(&b[o], &v, 4); }
  static void P64(std::vector<Byte>& b, size_t o, uint64_t v) { memcpy(&b[o], &v, 8); }

public:
  NroRomFSBuilder() { dirs.emplace_back(); }   
  bool Empty() const { return files.empty() && dirs.size() == 1; }

  int AddDir(const std::string& path) {
    int cur = 0;
    for (const auto& part : Split(path)) {
      int found = -1;
      for (int c : dirs[cur].dirs) if (dirs[c].name == part) { found = c; break; }
      if (found < 0) {
        Dir d; d.name = part; d.parent = cur;
        dirs.push_back(d);
        found = (int)dirs.size() - 1;
        dirs[cur].dirs.push_back(found);
      }
      cur = found;
    }
    return cur;
  }

  void AddFile(const std::string& path, std::vector<Byte>&& data) {
    auto parts = Split(path);
    if (parts.empty()) return;
    std::string name = parts.back(); parts.pop_back();
    std::string dirPath; for (auto& s : parts) dirPath += s + "/";
    File f; f.name = name; f.parent = AddDir(dirPath); f.data = std::move(data);
    files.push_back(std::move(f));
    dirs[files.back().parent].files.push_back((int)files.size() - 1);
  }

  void Build(std::vector<Byte>& out) {
    uint32_t dirMetaSize = 0, fileMetaSize = 0;
    for (auto& d : dirs) { d.metaOff = dirMetaSize;  dirMetaSize += 0x18 + (uint32_t)NroAlign(d.name.size(), 4); }
    for (auto& f : files) { f.metaOff = fileMetaSize; fileMetaSize += 0x20 + (uint32_t)NroAlign(f.name.size(), 4); }

    uint32_t dirHashCnt = HashCount((uint32_t)dirs.size());
    uint32_t fileHashCnt = HashCount((uint32_t)files.size());

    uint64_t dirHashOff = 0x50;
    uint64_t dirMetaOff = dirHashOff + dirHashCnt * 4ull;
    uint64_t fileHashOff = dirMetaOff + dirMetaSize;
    uint64_t fileMetaOff = fileHashOff + fileHashCnt * 4ull;
    uint64_t dataOff = NroAlign(fileMetaOff + fileMetaSize, 0x200);

    uint64_t cur = 0;
    for (auto& f : files) { cur = NroAlign(cur, 0x10); f.dataOff = cur; cur += f.data.size(); }

    out.assign((size_t)(dataOff + cur), 0);

    P64(out, 0x00, 0x50);
    P64(out, 0x08, dirHashOff);  P64(out, 0x10, dirHashCnt * 4ull);
    P64(out, 0x18, dirMetaOff);  P64(out, 0x20, dirMetaSize);
    P64(out, 0x28, fileHashOff); P64(out, 0x30, fileHashCnt * 4ull);
    P64(out, 0x38, fileMetaOff); P64(out, 0x40, fileMetaSize);
    P64(out, 0x48, dataOff);

    std::vector<uint32_t> dirHash(dirHashCnt, 0xFFFFFFFFu), fileHash(fileHashCnt, 0xFFFFFFFFu);

    for (size_t i = 0; i < dirs.size(); i++) {
      const Dir& d = dirs[i];
      size_t o = (size_t)(dirMetaOff + d.metaOff);
      uint32_t parentOff = (i == 0) ? 0 : dirs[d.parent].metaOff;
      uint32_t sibling = 0xFFFFFFFFu;
      if (i != 0) {
        const auto& sib = dirs[d.parent].dirs;
        for (size_t k = 0; k < sib.size(); k++)
          if (sib[k] == (int)i && k + 1 < sib.size()) sibling = dirs[sib[k + 1]].metaOff;
      }
      uint32_t child = d.dirs.empty() ? 0xFFFFFFFFu : dirs[d.dirs[0]].metaOff;
      uint32_t file = d.files.empty() ? 0xFFFFFFFFu : files[d.files[0]].metaOff;
      uint32_t h = PathHash(parentOff, d.name), b = h % dirHashCnt;
      P32(out, o + 0x00, parentOff); P32(out, o + 0x04, sibling);
      P32(out, o + 0x08, child);     P32(out, o + 0x0C, file);
      P32(out, o + 0x10, dirHash[b]); dirHash[b] = d.metaOff;
      P32(out, o + 0x14, (uint32_t)d.name.size());
      if (!d.name.empty()) memcpy(&out[o + 0x18], d.name.data(), d.name.size());
    }

    for (size_t i = 0; i < files.size(); i++) {
      const File& f = files[i];
      size_t o = (size_t)(fileMetaOff + f.metaOff);
      uint32_t parentOff = dirs[f.parent].metaOff;
      uint32_t sibling = 0xFFFFFFFFu;
      const auto& sib = dirs[f.parent].files;
      for (size_t k = 0; k < sib.size(); k++)
        if (sib[k] == (int)i && k + 1 < sib.size()) sibling = files[sib[k + 1]].metaOff;
      uint32_t h = PathHash(parentOff, f.name), b = h % fileHashCnt;
      P32(out, o + 0x00, parentOff); P32(out, o + 0x04, sibling);
      P64(out, o + 0x08, f.dataOff); P64(out, o + 0x10, f.data.size());
      P32(out, o + 0x18, fileHash[b]); fileHash[b] = f.metaOff;
      P32(out, o + 0x1C, (uint32_t)f.name.size());
      if (!f.name.empty()) memcpy(&out[o + 0x20], f.name.data(), f.name.size());
      if (!f.data.empty()) memcpy(&out[(size_t)(dataOff + f.dataOff)], f.data.data(), f.data.size());
    }

    memcpy(&out[(size_t)dirHashOff], dirHash.data(), dirHashCnt * 4);
    memcpy(&out[(size_t)fileHashOff], fileHash.data(), fileHashCnt * 4);
  }
};

class NROWriter {
public:
  std::vector<Byte> elf;                 
  bool hasElf = false;

  bool hasRaw = false;                  
  NroHeader rawHdr{};
  std::vector<Byte> rawSeg[3];

  std::vector<Byte> icon, nacp, romfsRaw;
  NroRomFSBuilder romfs;
  bool hasRomfsDir = false;
  bool alignedHeader = false;

  HRESULT Build(std::vector<Byte>& out) {
    NroHeader hdr{};
    memcpy(hdr.Magic, "NRO0", 4);
    std::vector<Byte> seg[3];

    if (hasElf) {
      RINOK(ParseElf(hdr, seg));
    }
    else if (hasRaw) {
      hdr = rawHdr;
      for (int i = 0; i < 3; i++) seg[i] = rawSeg[i];
    }
    else {
      logDebug(L"NROWriter: no ELF (or raw segments) supplied");
      return E_INVALIDARG;
    }

    if (hasRomfsDir && !romfsRaw.empty()) {
      logDebug(L"NROWriter: romfs.bin and romfs/ directory both present");
      return E_INVALIDARG;
    }

    uint64_t end = 0;
    for (int i = 0; i < 3; i++) end = std::max<uint64_t>(end, (uint64_t)hdr.Segments[i].FileOff + hdr.Segments[i].Size);
    if (end < 0x80 || end > kNroMaxImage) return E_INVALIDARG;

    hdr.version = 0;
    hdr.flags = alignedHeader ? 1 : 0;
    hdr.size = (uint32_t)end;

    out.assign((size_t)end, 0);
    for (int i = 0; i < 3; i++) {
      if (seg[i].size() > hdr.Segments[i].Size) return E_INVALIDARG;
      if (!seg[i].empty()) memcpy(&out[hdr.Segments[i].FileOff], seg[i].data(), seg[i].size());
    }
    memcpy(&out[sizeof(NroStart)], &hdr, sizeof(hdr));   

    std::vector<Byte> romfsData;
    if (hasRomfsDir) romfs.Build(romfsData); else romfsData = romfsRaw;

    if (icon.empty() && nacp.empty() && romfsData.empty()) return S_OK;

    NroAssetHeader ah{};
    memcpy(ah.magic, "ASET", 4);
    uint64_t off = sizeof(ah);
    if (!icon.empty()) { ah.icon = { off, icon.size() };      off += icon.size(); }
    if (!nacp.empty()) { ah.nacp = { off, nacp.size() };      off += nacp.size(); }
    if (!romfsData.empty()) { ah.romfs = { off, romfsData.size() }; off += romfsData.size(); }

    out.resize((size_t)(end + off));
    memcpy(&out[(size_t)end], &ah, sizeof(ah));
    if (!icon.empty())      memcpy(&out[(size_t)(end + ah.icon.offset)], icon.data(), icon.size());
    if (!nacp.empty())      memcpy(&out[(size_t)(end + ah.nacp.offset)], nacp.data(), nacp.size());
    if (!romfsData.empty()) memcpy(&out[(size_t)(end + ah.romfs.offset)], romfsData.data(), romfsData.size());
    return S_OK;
  }

private:
  HRESULT ParseElf(NroHeader& hdr, std::vector<Byte> seg[3]) {
    if (elf.size() < sizeof(NroElf64Ehdr)) { logDebug(L"NRO: input too small for ELF"); return E_INVALIDARG; }
    const NroElf64Ehdr* eh = (const NroElf64Ehdr*)elf.data();
    if (memcmp(eh->e_ident, "\x7f""ELF", 4) != 0 || eh->e_machine != NRO_EM_AARCH64) {
      logDebug(L"NRO: ELF is not AArch64");
      return E_INVALIDARG;
    }
    uint64_t phEnd = eh->e_phoff + (uint64_t)eh->e_phnum * sizeof(NroElf64Phdr);
    if (eh->e_phentsize != sizeof(NroElf64Phdr) || phEnd < eh->e_phoff || phEnd > elf.size()) {
      logDebug(L"NRO: program headers outside file");
      return E_INVALIDARG;
    }
    const NroElf64Phdr* ph = (const NroElf64Phdr*)&elf[(size_t)eh->e_phoff];

    std::vector<const NroElf64Phdr*> loads;
    for (unsigned i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == NRO_PT_LOAD) loads.push_back(&ph[i]);
    if (loads.size() < 3) { logDebug(L"NRO: expected at least 3 PT_LOAD segments"); return E_INVALIDARG; }

    for (int i = 0; i < 3; i++) {
      const NroElf64Phdr* p = loads[i];
      if (p->p_offset + p->p_filesz > elf.size() || p->p_vaddr > kNroMaxImage || p->p_filesz > kNroMaxImage)
        return E_INVALIDARG;
      hdr.Segments[i].FileOff = (uint32_t)p->p_vaddr;
      hdr.Segments[i].Size = (uint32_t)NroAlign(p->p_filesz, 0x1000);
      seg[i].assign(&elf[(size_t)p->p_offset], &elf[(size_t)p->p_offset] + (size_t)p->p_filesz);
    }

    hdr.bssSize = 0;
    if (loads.size() >= 4) {
      uint64_t tmp = NroAlign(loads[3]->p_filesz, 0x1000);
      if (loads[3]->p_memsz > tmp) hdr.bssSize = (uint32_t)NroAlign(loads[3]->p_memsz - tmp, 0x1000);
    }
    else if (loads[2]->p_memsz > hdr.Segments[2].Size) {
      hdr.bssSize = (uint32_t)NroAlign(loads[2]->p_memsz - hdr.Segments[2].Size, 0x1000);
    }

    if (eh->e_shoff && eh->e_shentsize == sizeof(NroElf64Shdr) &&
      eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(NroElf64Shdr) <= elf.size()) {
      for (unsigned i = 0; i < eh->e_shnum; i++) {
        const NroElf64Shdr* sh = (const NroElf64Shdr*)&elf[(size_t)(eh->e_shoff + (uint64_t)i * sizeof(NroElf64Shdr))];
        if (sh->sh_type != NRO_SHT_NOTE || sh->sh_offset + sizeof(NroElf64Nhdr) > elf.size()) continue;
        const NroElf64Nhdr* nh = (const NroElf64Nhdr*)&elf[(size_t)sh->sh_offset];
        uint64_t nameOff = sh->sh_offset + sizeof(NroElf64Nhdr);
        uint64_t descOff = nameOff + nh->n_namesz;
        if (nh->n_type == NRO_NT_GNU_BUILD_ID && nh->n_namesz == 4 &&
          descOff + nh->n_descsz <= elf.size() && memcmp(&elf[(size_t)nameOff], "GNU\0", 4) == 0) {
          memcpy(hdr.BuildId, &elf[(size_t)descOff], std::min<size_t>(nh->n_descsz, 0x20));
        }
      }
    }
    return S_OK;
  }
};

class NROHandler {
public:
  struct FileInfo {
    std::string path;
    uint64_t offset = 0;
    uint64_t size = 0;
    bool isFolder = false;
  };

  std::vector<FileInfo> items;
  NroHeader header{};
  uint64_t archiveSize = 0;
  CMyComPtr<IInStream> m_stream;

  void Close() {
    items.clear();
    header = NroHeader();
    archiveSize = 0;
    m_stream.Release();
  }
  void ReleaseStream() { m_stream.Release(); }

  std::string BuildIdHex() const {
    static const char* hx = "0123456789ABCDEF";
    std::string s; bool any = false;
    for (int i = 0; i < 0x20; i++) { s += hx[header.BuildId[i] >> 4]; s += hx[header.BuildId[i] & 15]; any |= header.BuildId[i] != 0; }
    return any ? s : std::string();
  }

  HRESULT Open(IInStream* stream) {
    Close();
    m_stream = stream;
    RINOK(stream->Seek(0, STREAM_SEEK_END, &archiveSize));
    if (archiveSize < 0x80) return S_FALSE;

    Byte buf[0x80];
    RINOK(ReadAt(0, buf, sizeof(buf)));
    if (memcmp(buf + 0x10, "NRO0", 4) != 0) return S_FALSE;
    memcpy(&header, buf + 0x10, sizeof(header));
    logDebug(L"NRO: header parsed");

    static const char* segNames[3] = { "text.bin", "rodata.bin", "data.bin" };
    for (int i = 0; i < 3; i++) {
      uint64_t o = header.Segments[i].FileOff, s = header.Segments[i].Size;
      if (o + s > archiveSize) return S_FALSE;
      FileInfo fi; fi.path = segNames[i]; fi.offset = o; fi.size = s;
      items.push_back(fi);
    }

    uint64_t assetBase = header.size;
    if (assetBase + sizeof(NroAssetHeader) <= archiveSize) {
      NroAssetHeader ah;
      RINOK(ReadAt(assetBase, &ah, sizeof(ah)));
      if (memcmp(ah.magic, "ASET", 4) == 0) {
        auto add = [&](const char* name, const NroAssetSection& s) {
          if (s.size && assetBase + s.offset + s.size <= archiveSize) {
            FileInfo fi; fi.path = name; fi.offset = assetBase + s.offset; fi.size = s.size;
            items.push_back(fi);
          }
          };
        add("icon.jpg", ah.icon);
        add("control.nacp", ah.nacp);
        add("romfs.bin", ah.romfs);
      }
    }
    logDebug(L"NRO: loaded " + std::to_wstring(items.size()) + L" items");
    return S_OK;
  }

  HRESULT ReadItem(size_t index, std::vector<Byte>& data) {
    if (index >= items.size() || !m_stream) return E_FAIL;
    const FileInfo& it = items[index];
    if (it.size > kNroMaxImage) return E_FAIL;
    data.resize((size_t)it.size);
    if (data.empty()) return S_OK;
    return ReadAt(it.offset, data.data(), data.size());
  }

  HRESULT ExtractFile(size_t index, ISequentialOutStream* out) {
    if (index >= items.size() || !m_stream) return E_FAIL;
    const FileInfo& it = items[index];
    if (it.isFolder) return S_OK;
    RINOK(m_stream->Seek(it.offset, STREAM_SEEK_SET, nullptr));
    std::vector<Byte> chunk(1 << 20);
    uint64_t left = it.size;
    while (left) {
      size_t n = (size_t)std::min<uint64_t>(left, chunk.size());
      RINOK(ReadStream_FALSE(m_stream, chunk.data(), n));
      RINOK(WriteStream(out, chunk.data(), n));
      left -= n;
    }
    return S_OK;
  }

private:
  HRESULT ReadAt(uint64_t off, void* buf, size_t size) {
    RINOK(m_stream->Seek(off, STREAM_SEEK_SET, nullptr));
    return ReadStream_FALSE(m_stream, buf, size);
  }
};