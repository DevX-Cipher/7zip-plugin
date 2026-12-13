#define INITGUID
#include <cwchar>
#include <set>
#include "Alloc.h"
#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "MyVector.h"
#include "ProgressUtils.h"
#include "PropVariant.h"
#include "RegisterArc.h"
#include "StringConvert.h"
#include "StreamUtils.h"
#include "NRO.h"
#include "NSP.h"

using namespace NWindows;

namespace NArchive {
  namespace NNRO {

    static const PROPID kProps[] = { kpidPath, kpidSize, kpidIsDir };
    static const PROPID kArcProps[] = { kpidHostOS, kpidComment, kpidPhySize };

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

    class CHandler :
      public IInArchive,
      public IOutArchive,
      public ISetProperties,
      public CMyUnknownImp
    {
    public:
      MY_UNKNOWN_IMP3(IInArchive, IOutArchive, ISetProperties)
        INTERFACE_IInArchive(override)
        INTERFACE_IOutArchive(override)
        STDMETHOD(SetProperties)(const wchar_t* const* names, const PROPVARIANT* values, UInt32 numProps) override;

      NROHandler m_nro;
      bool m_alignedHeader = false;
    };

    IMP_IInArchive_Props
      IMP_IInArchive_ArcProps

      STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value)
    {
      NCOM::CPropVariant prop;
      switch (propID) {
      case kpidHostOS: prop = L"Nintendo Switch NRO"; break;
      case kpidComment: {
        std::string id = m_nro.BuildIdHex();
        if (!id.empty()) { std::wstring w = L"BuildID: " + std::wstring(id.begin(), id.end()); prop = w.c_str(); }
        break;
      }
      case kpidPhySize: prop = (UInt64)m_nro.archiveSize; break;
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Open(IInStream* stream, const UInt64*, IArchiveOpenCallback*)
    {
      COM_TRY_BEGIN
        Close();
      if (!stream) return S_FALSE;
      HRESULT hr = m_nro.Open(stream);
      if (hr != S_OK) { m_nro.Close(); return (FAILED(hr) ? hr : S_FALSE); }
      logDebug(L"NRO Open: SUCCESS");
      return S_OK;
      COM_TRY_END
    }

    STDMETHODIMP CHandler::Close()
    {
      m_nro.Close();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems)
    {
      if (!numItems) return E_POINTER;
      *numItems = (UInt32)m_nro.items.size();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value)
    {
      if (!value) return E_POINTER;
      NCOM::CPropVariant prop;
      if (index < m_nro.items.size()) {
        const auto& it = m_nro.items[index];
        switch (propID) {
        case kpidPath: {
          AString a(it.path.c_str());
          prop = MultiByteToUnicodeString(a, CP_UTF8);
          break;
        }
        case kpidSize:  prop = (UInt64)it.size; break;
        case kpidIsDir: prop = it.isFolder; break;
        }
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback)
    {
      COM_TRY_BEGIN
        bool allFiles = (numItems == (UInt32)(Int32)-1);
      if (allFiles) numItems = (UInt32)m_nro.items.size();
      if (numItems == 0) return S_OK;

      UInt64 total = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        if (idx < m_nro.items.size()) total += m_nro.items[idx].size;
      }
      extractCallback->SetTotal(total);

      UInt64 done = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        RINOK(extractCallback->SetCompleted(&done));
        if (idx >= m_nro.items.size()) continue;

        Int32 askMode = testMode ? NExtract::NAskMode::kTest : NExtract::NAskMode::kExtract;
        CMyComPtr<ISequentialOutStream> outStream;
        RINOK(extractCallback->GetStream(idx, &outStream, askMode));
        if (!testMode && !outStream) continue;

        RINOK(extractCallback->PrepareOperation(askMode));
        Int32 res = NExtract::NOperationResult::kOK;
        if (!testMode) {
          HRESULT hr = m_nro.ExtractFile(idx, outStream);
          if (hr == E_NOTIMPL) res = NExtract::NOperationResult::kUnsupportedMethod;
          else if (FAILED(hr) || hr == S_FALSE) res = NExtract::NOperationResult::kDataError;
        }
        outStream.Release();
        done += m_nro.items[idx].size;
        RINOK(extractCallback->SetOperationResult(res));
      }
      return S_OK;
      COM_TRY_END
    }

    STDMETHODIMP CHandler::GetFileTimeType(UInt32* type)
    {
      if (!type) return E_POINTER;
      *type = NFileTimeType::kWindows;
      return S_OK;
    }

    STDMETHODIMP CHandler::SetProperties(const wchar_t* const* names, const PROPVARIANT* values, UInt32 numProps)
    {
      for (UInt32 i = 0; i < numProps; i++) {
        if (_wcsicmp(names[i], L"ah") == 0 || _wcsicmp(names[i], L"alignedheader") == 0) {
          const PROPVARIANT& v = values[i];
          if (v.vt == VT_EMPTY) m_alignedHeader = true;
          else if (v.vt == VT_BOOL) m_alignedHeader = (v.boolVal != VARIANT_FALSE);
          else if (v.vt == VT_BSTR) m_alignedHeader = (_wcsicmp(v.bstrVal, L"off") != 0 && _wcsicmp(v.bstrVal, L"0") != 0);
          else return E_INVALIDARG;
        }
      }
      return S_OK;
    }

    STDMETHODIMP CHandler::UpdateItems(ISequentialOutStream* outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
    {
      COM_TRY_BEGIN
        logDebug(L"NRO UpdateItems: numItems=" + std::to_wstring(numItems));
      if (!callback) return E_FAIL;

      NROWriter writer;
      writer.alignedHeader = m_alignedHeader || (m_nro.header.flags & 1);
      bool haveElf = false, haveIcon = false, haveNacp = false;
      bool haveRawSeg[3] = { false, false, false };
      UInt64 completed = 0;

      for (UInt32 i = 0; i < numItems; i++) {
        Int32 newData = 0, newProps = 0;
        UInt32 indexInArchive = (UInt32)-1;
        RINOK(callback->GetUpdateItemInfo(i, &newData, &newProps, &indexInArchive));

        NCOM::CPropVariant prop;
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
          if (indexInArchive >= m_nro.items.size()) return E_FAIL;
          path = m_nro.items[indexInArchive].path;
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
          if (indexInArchive >= m_nro.items.size()) return E_FAIL;
          RINOK(m_nro.ReadItem(indexInArchive, data));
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
        writer.alignedHeader = m_alignedHeader || (writer.rawHdr.flags & 1);
        writer.hasRaw = true;
      }
      if (!haveElf && !writer.hasRaw) {
        logDebug(L"NRO: add an .elf file to create an NRO");
        return E_INVALIDARG;
      }

      std::vector<Byte> image;
      RINOK(writer.Build(image));
      m_nro.ReleaseStream();
      RINOK(WriteStream(outStream, image.data(), image.size()));
      logDebug(L"NRO UpdateItems: wrote " + std::to_wstring(image.size()) + L" bytes");
      return S_OK;
      COM_TRY_END
    }

    API_FUNC_IsArc IsArc_NRO(const Byte* p, size_t size)
    {
      if (size < 0x14) return k_IsArc_Res_NEED_MORE;
      return memcmp(p + 0x10, "NRO0", 4) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
    }

    static IInArchive* CreateArcIn() { return new CHandler(); }
    static IOutArchive* CreateArcOut() { return new CHandler(); }

    static const CArcInfo g_ArcInfo_NRO = {
      0,
      0xE5,
      0,
      0,
      0,
      nullptr,
      "Switch NRO",
      "nro",
      nullptr,
      CreateArcIn,
      CreateArcOut,
      IsArc_NRO
    };

    struct CRegisterArc_NRO { CRegisterArc_NRO() { RegisterArc(&g_ArcInfo_NRO); } };
    static CRegisterArc_NRO g_RegisterArc_NRO;

  }

  // ===================== Switch NSP (PFS0) =====================

  namespace NNSP {

    static const PROPID kProps[] = { kpidPath, kpidSize };
    static const PROPID kArcProps[] = { kpidHostOS, kpidPhySize };

    class CHandler :
      public IInArchive,
      public IOutArchive,
      public CMyUnknownImp
    {
    public:
      MY_UNKNOWN_IMP2(IInArchive, IOutArchive)
        INTERFACE_IInArchive(override)
        INTERFACE_IOutArchive(override)

        NSPHandler m_nsp;
    };

    IMP_IInArchive_Props
      IMP_IInArchive_ArcProps

      STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value)
    {
      NCOM::CPropVariant prop;
      switch (propID) {
      case kpidHostOS: prop = L"Nintendo Switch NSP"; break;
      case kpidPhySize: prop = (UInt64)m_nsp.archiveSize; break;
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Open(IInStream* stream, const UInt64*, IArchiveOpenCallback*)
    {
      COM_TRY_BEGIN
        Close();
      if (!stream) return S_FALSE;
      HRESULT hr = m_nsp.Open(stream);
      if (hr != S_OK) { m_nsp.Close(); return (FAILED(hr) ? hr : S_FALSE); }
      return S_OK;
      COM_TRY_END
    }

    STDMETHODIMP CHandler::Close()
    {
      m_nsp.Close();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems)
    {
      if (!numItems) return E_POINTER;
      *numItems = (UInt32)m_nsp.items.size();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value)
    {
      if (!value) return E_POINTER;
      NCOM::CPropVariant prop;
      if (index < m_nsp.items.size()) {
        const auto& it = m_nsp.items[index];
        switch (propID) {
        case kpidPath: {
          AString a(it.path.c_str());
          prop = MultiByteToUnicodeString(a, CP_UTF8);
          break;
        }
        case kpidSize: prop = (UInt64)it.size; break;
        }
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback)
    {
      COM_TRY_BEGIN
        bool allFiles = (numItems == (UInt32)(Int32)-1);
      if (allFiles) numItems = (UInt32)m_nsp.items.size();
      if (numItems == 0) return S_OK;

      UInt64 total = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        if (idx < m_nsp.items.size()) total += m_nsp.items[idx].size;
      }
      RINOK(extractCallback->SetTotal(total));

      UInt64 done = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        RINOK(extractCallback->SetCompleted(&done));
        if (idx >= m_nsp.items.size()) continue;

        Int32 askMode = testMode ? NExtract::NAskMode::kTest : NExtract::NAskMode::kExtract;
        CMyComPtr<ISequentialOutStream> outStream;
        RINOK(extractCallback->GetStream(idx, &outStream, askMode));
        if (!testMode && !outStream) continue;

        RINOK(extractCallback->PrepareOperation(askMode));
        HRESULT hr = m_nsp.ExtractFile(idx, outStream, extractCallback, done);
        if (FAILED(hr)) return hr;
        outStream.Release();
        done += m_nsp.items[idx].size;
        RINOK(extractCallback->SetOperationResult(hr == S_OK
          ? NExtract::NOperationResult::kOK
          : NExtract::NOperationResult::kDataError));
      }
      return S_OK;
      COM_TRY_END
    }

    STDMETHODIMP CHandler::GetFileTimeType(UInt32* type)
    {
      if (!type) return E_POINTER;
      *type = NFileTimeType::kWindows;
      return S_OK;
    }

    // Data is streamed, so large NSPs are never held in memory
    STDMETHODIMP CHandler::UpdateItems(ISequentialOutStream* outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
    {
      COM_TRY_BEGIN
        if (!outStream || !callback) return E_FAIL;

      NSPWriter writer;
      std::set<std::string> seen;
      UInt64 total = 0;

      // Pass 1: names and sizes, needed for the header
      for (UInt32 i = 0; i < numItems; i++) {
        Int32 newData = 0, newProps = 0;
        UInt32 indexInArchive = (UInt32)-1;
        RINOK(callback->GetUpdateItemInfo(i, &newData, &newProps, &indexInArchive));

        NCOM::CPropVariant prop;
        RINOK(callback->GetProperty(i, kpidIsDir, &prop));
        if (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE) continue;   // PFS0 has no folders
        prop.Clear();

        NSPWriter::Item item;
        item.updateIndex = i;
        item.fromArchive = !newData;

        if (item.fromArchive || !newProps) {
          if (indexInArchive >= m_nsp.items.size()) return E_FAIL;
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
          item.name = m_nsp.items[indexInArchive].path;

        if (item.fromArchive) {
          item.srcIndex = indexInArchive;
          item.size = m_nsp.items[indexInArchive].size;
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

      // Pass 2: file data, in the same order as the header
      UInt64 done = 0;
      for (const auto& item : writer.items) {
        HRESULT hr = S_OK;
        if (item.fromArchive)
          hr = m_nsp.ExtractFile(item.srcIndex, outStream, callback, done);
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
      COM_TRY_END
    }

    API_FUNC_IsArc IsArc_NSP(const Byte* p, size_t size)
    {
      if (size < 4) return k_IsArc_Res_NEED_MORE;
      return memcmp(p, "PFS0", 4) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
    }

    static IInArchive* CreateArcIn() { return new CHandler(); }
    static IOutArchive* CreateArcOut() { return new CHandler(); }

    static const CArcInfo g_ArcInfo_NSP = {
      0,
      0xE6,           // must not clash with another format ID
      0,
      0,
      0,
      nullptr,
      "Switch NSP",
      "nsp",
      nullptr,
      CreateArcIn,
      CreateArcOut,
      IsArc_NSP
    };

    struct CRegisterArc_NSP { CRegisterArc_NSP() { RegisterArc(&g_ArcInfo_NSP); } };
    static CRegisterArc_NSP g_RegisterArc_NSP;

  }
}