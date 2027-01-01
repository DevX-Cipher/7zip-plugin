#pragma once
#include <set>

#include "NCA.h"
#include "NRO.h"
#include "NSP.h"
#include "XCI.h"
#include "PropVariant.h"
#include "StringConvert.h"

enum SWITCH_FORMAT {
  SWITCH_FORMAT_UNKNOWN = 0,
  SWITCH_FORMAT_NRO = 1,
  SWITCH_FORMAT_NSP = 2,
  SWITCH_FORMAT_XCI = 3,
  SWITCH_FORMAT_NCA = 4
};

class SwitchArchive {
  SWITCH_FORMAT format = SWITCH_FORMAT_UNKNOWN;
  NROHandler nro;
  NSPHandler nsp;
  XCIHandler xci;
  NCAHandler nca;

public:
  struct FileInfo {
    std::string path;
    uint64_t size = 0;
    bool isFolder = false;
  };

  std::vector<FileInfo> items;

  SWITCH_FORMAT GetFormat() const { return format; }
  std::string BuildIdHex() const { return format == SWITCH_FORMAT_NRO ? nro.BuildIdHex() : std::string(); }
  std::string Problem() const { return format == SWITCH_FORMAT_NCA ? nca.problem : std::string(); }

  uint64_t PhysicalSize() const {
    switch (format) {
    case SWITCH_FORMAT_NRO: return nro.archiveSize;
    case SWITCH_FORMAT_NSP: return nsp.archiveSize;
    case SWITCH_FORMAT_XCI: return xci.archiveSize;
    case SWITCH_FORMAT_NCA: return nca.archiveSize;
    default: return 0;
    }
  }

  void Close() {
    nro.Close();
    nsp.Close();
    xci.Close();
    nca.Close();
    items.clear();
    format = SWITCH_FORMAT_UNKNOWN;
  }

  HRESULT Open(IInStream* stream) {
    Close();
    RINOK(DetectFormat(stream));

    HRESULT hr = S_FALSE;
    switch (format) {
    case SWITCH_FORMAT_NRO:
      hr = nro.Open(stream);
      if (hr == S_OK)
        for (const auto& f : nro.items) items.push_back({ f.path, f.size, f.isFolder });
      break;
    case SWITCH_FORMAT_NSP:
      hr = nsp.Open(stream);
      if (hr == S_OK)
        for (const auto& f : nsp.items) items.push_back({ f.path, f.size, false });
      break;
    case SWITCH_FORMAT_XCI:
      hr = xci.Open(stream);
      if (hr == S_OK)
        for (const auto& f : xci.items) items.push_back({ f.path, f.size, f.isFolder });
      break;
    case SWITCH_FORMAT_NCA:
      hr = nca.Open(stream);
      if (hr == S_OK)
        for (const auto& f : nca.items) items.push_back({ f.path, f.size, f.isFolder });
      break;
    default:
      break;
    }
    return hr;
  }

  HRESULT ExtractFile(size_t index, ISequentialOutStream* out,
                      IProgress* progress, uint64_t done, bool& hashOk) {
    hashOk = true;
    switch (format) {
    case SWITCH_FORMAT_NRO: return out ? nro.ExtractFile(index, out) : S_OK;
    case SWITCH_FORMAT_NSP: return nsp.ExtractFile(index, out, progress, done);
    case SWITCH_FORMAT_XCI: return xci.ExtractFile(index, out, progress, done, hashOk);
    case SWITCH_FORMAT_NCA: return nca.ExtractFile(index, out, progress, done);
    default: return E_FAIL;
    }
  }

  HRESULT WriteNRO(ISequentialOutStream* outStream, UInt32 numItems,
                   IArchiveUpdateCallback* callback, bool forceAligned) {
        logDebug(L"NRO UpdateItems: numItems=" + std::to_wstring(numItems));
      if (!callback) return E_FAIL;

      NROWriter writer;
      writer.alignedHeader = forceAligned || (nro.header.flags & 1);
      bool haveElf = false, haveIcon = false, haveNacp = false;
      bool haveRawSeg[3] = { false, false, false };
      UInt64 completed = 0;

      for (UInt32 i = 0; i < numItems; i++) {
        Int32 newData = 0, newProps = 0;
        UInt32 indexInArchive = (UInt32)-1;
        RINOK(callback->GetUpdateItemInfo(i, &newData, &newProps, &indexInArchive));

        NWindows::NCOM::CPropVariant prop;
        std::string path;
        if (newProps) {
          RINOK(callback->GetProperty(i, kpidPath, &prop));
          if (prop.vt != VT_BSTR) return E_INVALIDARG;
          AString apath = UnicodeStringToMultiByte(UString(prop.bstrVal), CP_UTF8);
          path = apath.Ptr();
          std::replace(path.begin(), path.end(), '\\', '/');
          prop.Clear();
        }
        else {
          if (indexInArchive >= nro.items.size()) return E_FAIL;
          path = nro.items[indexInArchive].path;
        }

        RINOK(callback->GetProperty(i, kpidIsDir, &prop));
        bool isDir = (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE);
        prop.Clear();

        std::string lower = ToLower(path), base = ToLower(BaseName(path)), rel;
        bool isRomfs = RomfsRelative(lower, path, rel);

        if (isDir) {
          if (isRomfs && !rel.empty()) { writer.hasRomfsDir = true; writer.romfs.AddDir(rel); }
          else if (lower == "romfs") writer.hasRomfsDir = true;
          continue;
        }

        std::vector<Byte> data;
        bool fromArchive = (indexInArchive != (UInt32)-1 && newData == 0);
        if (fromArchive) {
          if (indexInArchive >= nro.items.size()) return E_FAIL;
          RINOK(nro.ReadItem(indexInArchive, data));
        }
        else {
          RINOK(callback->GetProperty(i, kpidSize, &prop));
          UInt64 size = (prop.vt == VT_UI8) ? prop.uhVal.QuadPart : 0;
          prop.Clear();
          if (size > kNroMaxImage) return E_INVALIDARG;
          if (size) {
            CMyComPtr<ISequentialInStream> in;
            RINOK(callback->GetStream(i, &in));
            if (!in) return E_FAIL;
            data.resize((size_t)size);
            RINOK(ReadStream_FALSE(in, data.data(), data.size()));
          }
          else {
            CMyComPtr<ISequentialInStream> in;
            RINOK(callback->GetStream(i, &in));
          }
          RINOK(callback->SetOperationResult(NArchive::NUpdate::NOperationResult::kOK));
        }

        if (isRomfs) {
          writer.hasRomfsDir = true;
          writer.romfs.AddFile(rel, std::move(data));
        }
        else if (EndsWith(base, ".elf")) {
          if (haveElf) { logDebug(L"NRO: more than one ELF supplied"); return E_INVALIDARG; }
          writer.elf = std::move(data); writer.hasElf = haveElf = true;
        }
        else if (base == "text.bin" || base == "rodata.bin" || base == "data.bin") {
          int s = (base == "text.bin") ? 0 : (base == "rodata.bin") ? 1 : 2;
          writer.rawSeg[s] = std::move(data); haveRawSeg[s] = true;
        }
        else if (EndsWith(base, ".jpg") || EndsWith(base, ".jpeg")) {
          if (!haveIcon || !fromArchive) { writer.icon = std::move(data); haveIcon = true; }
        }
        else if (EndsWith(base, ".nacp")) {
          if (!haveNacp || !fromArchive) { writer.nacp = std::move(data); haveNacp = true; }
        }
        else if (base == "romfs.bin") {
          writer.romfsRaw = std::move(data);
        }
        else {
          logDebug(L"NRO: ignoring unrelated item");
        }

        completed++;
        callback->SetCompleted(&completed);
      }

      if (!haveElf && haveRawSeg[0] && haveRawSeg[1] && haveRawSeg[2]) {
        const std::vector<Byte>& t = writer.rawSeg[0];
        if (t.size() < 0x80 || memcmp(t.data() + 0x10, "NRO0", 4) != 0)
          return E_INVALIDARG;
        memcpy(&writer.rawHdr, t.data() + 0x10, sizeof(NroHeader));
        writer.alignedHeader = forceAligned || (writer.rawHdr.flags & 1);
        writer.hasRaw = true;
      }
      if (!haveElf && !writer.hasRaw) {
        logDebug(L"NRO: add an .elf file to create an NRO");
        return E_INVALIDARG;
      }

      std::vector<Byte> image;
      RINOK(writer.Build(image));
      nro.ReleaseStream();
      RINOK(WriteStream(outStream, image.data(), image.size()));
      logDebug(L"NRO UpdateItems: wrote " + std::to_wstring(image.size()) + L" bytes");
      return S_OK;
  }

  HRESULT WriteNSP(ISequentialOutStream* outStream, UInt32 numItems,
                   IArchiveUpdateCallback* callback) {
      if (!outStream || !callback) return E_FAIL;

      NSPWriter writer;
      std::set<std::string> seen;
      UInt64 total = 0;

      for (UInt32 i = 0; i < numItems; i++) {
        Int32 newData = 0, newProps = 0;
        UInt32 indexInArchive = (UInt32)-1;
        RINOK(callback->GetUpdateItemInfo(i, &newData, &newProps, &indexInArchive));

        NWindows::NCOM::CPropVariant prop;
        RINOK(callback->GetProperty(i, kpidIsDir, &prop));
        if (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE) continue;   
        prop.Clear();

        NSPWriter::Item item;
        item.updateIndex = i;
        item.fromArchive = !newData;

        if (item.fromArchive || !newProps) {
          if (indexInArchive >= nsp.items.size()) return E_FAIL;
        }

        if (newProps) {
          RINOK(callback->GetProperty(i, kpidPath, &prop));
          if (prop.vt != VT_BSTR) return E_INVALIDARG;
          AString apath = UnicodeStringToMultiByte(UString(prop.bstrVal), CP_UTF8);
          std::string path = apath.Ptr();
          size_t slash = path.find_last_of("/\\");
          if (slash != std::string::npos) path = path.substr(slash + 1);
          item.name = NSPHandler::SafeName(path);
          prop.Clear();
        }
        else
          item.name = nsp.items[indexInArchive].path;

        if (item.fromArchive) {
          item.srcIndex = indexInArchive;
          item.size = nsp.items[indexInArchive].size;
        }
        else {
          RINOK(callback->GetProperty(i, kpidSize, &prop));
          if (prop.vt != VT_UI8) return E_INVALIDARG;
          item.size = prop.uhVal.QuadPart;
        }

        if (!seen.insert(item.name).second) {
          logDebug(L"NSP: two files have the same name");
          return E_INVALIDARG;
        }
        total += item.size;
        writer.items.push_back(item);
      }

      std::vector<Byte> header;
      RINOK(writer.BuildHeader(header));
      RINOK(callback->SetTotal(total));
      RINOK(WriteStream(outStream, header.data(), header.size()));

      UInt64 done = 0;
      for (const auto& item : writer.items) {
        HRESULT hr = S_OK;
        if (item.fromArchive)
          hr = nsp.ExtractFile(item.srcIndex, outStream, callback, done);
        else {
          CMyComPtr<ISequentialInStream> in;
          RINOK(callback->GetStream(item.updateIndex, &in));
          if (!in) return E_FAIL;
          hr = NspCopy(in, outStream, item.size, callback, done);
        }
        if (hr != S_OK) return FAILED(hr) ? hr : E_FAIL;
        if (!item.fromArchive)
          RINOK(callback->SetOperationResult(NArchive::NUpdate::NOperationResult::kOK));
        done += item.size;
      }
      return S_OK;
  }

private:
  HRESULT DetectFormat(IInStream* stream) {
    uint64_t fileSize = 0;
    RINOK(stream->Seek(0, STREAM_SEEK_END, &fileSize));

    auto has = [&](uint64_t off, const char* magic) {
      char buf[4];
      return off + 4 <= fileSize &&
        stream->Seek(off, STREAM_SEEK_SET, nullptr) == S_OK &&
        ReadStream_FALSE(stream, buf, 4) == S_OK &&
        memcmp(buf, magic, 4) == 0;
    };

    if (has(0, "PFS0")) format = SWITCH_FORMAT_NSP;
    else if (has(0x10, "NRO0")) format = SWITCH_FORMAT_NRO;
    else if (has(0x100, "HEAD") || has(0x1100, "HEAD")) format = SWITCH_FORMAT_XCI;
    else if (NCAHandler::IsNca(stream)) format = SWITCH_FORMAT_NCA;
    else return S_FALSE;
    return S_OK;
  }

  static std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)tolower(c); });
    return s;
  }
  static bool EndsWith(const std::string& s, const char* suf) {
    size_t n = strlen(suf);
    return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
  }
  static std::string BaseName(const std::string& p) {
    size_t k = p.find_last_of("/\\");
    return k == std::string::npos ? p : p.substr(k + 1);
  }
  static bool RomfsRelative(const std::string& lowerPath, const std::string& origPath, std::string& rel) {
    std::string p = lowerPath;
    size_t pos = 0;
    if (p.compare(0, 6, "romfs/") == 0 || p.compare(0, 6, "romfs\\") == 0) pos = 6;
    else {
      size_t a = p.find("/romfs/"); if (a == std::string::npos) a = p.find("\\romfs\\");
      if (a == std::string::npos) return false;
      pos = a + 7;
    }
    rel = origPath.substr(pos);
    return true;
  }
};
