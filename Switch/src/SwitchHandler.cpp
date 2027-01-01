#define INITGUID
#include <cwchar>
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
#include "SwitchHandler.h"

using namespace NWindows;

namespace NArchive {
  namespace NSwitch {

    static const PROPID kProps[] = { kpidPath, kpidSize, kpidIsDir };
    static const PROPID kArcProps[] = { kpidHostOS, kpidComment, kpidPhySize };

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

      CHandler(SWITCH_FORMAT defaultFormat) : m_defaultFormat(defaultFormat) {}

      SwitchArchive m_archive;
      SWITCH_FORMAT m_defaultFormat;  
      bool m_alignedHeader = false;    
    };

    class CHandlerNRO : public CHandler { public: CHandlerNRO() : CHandler(SWITCH_FORMAT_NRO) {} };
    class CHandlerNSP : public CHandler { public: CHandlerNSP() : CHandler(SWITCH_FORMAT_NSP) {} };
    class CHandlerXCI : public CHandler { public: CHandlerXCI() : CHandler(SWITCH_FORMAT_XCI) {} };
    class CHandlerNCA : public CHandler { public: CHandlerNCA() : CHandler(SWITCH_FORMAT_NCA) {} };

    IMP_IInArchive_Props
      IMP_IInArchive_ArcProps

      STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value)
    {
      NCOM::CPropVariant prop;
      switch (propID) {
      case kpidHostOS:
        switch (m_archive.GetFormat()) {
        case SWITCH_FORMAT_NRO: prop = L"Nintendo Switch NRO"; break;
        case SWITCH_FORMAT_NSP: prop = L"Nintendo Switch NSP"; break;
        case SWITCH_FORMAT_XCI: prop = L"Nintendo Switch XCI"; break;
        case SWITCH_FORMAT_NCA: prop = L"Nintendo Switch NCA"; break;
        default: break;
        }
        break;
      case kpidComment: {
        std::string id = m_archive.BuildIdHex();
        std::string text = id.empty() ? m_archive.Problem() : "BuildID: " + id;
        if (!text.empty()) { std::wstring w(text.begin(), text.end()); prop = w.c_str(); }
        break;
      }
      case kpidPhySize: prop = (UInt64)m_archive.PhysicalSize(); break;
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Open(IInStream* stream, const UInt64*, IArchiveOpenCallback*)
    {
      COM_TRY_BEGIN
        Close();
      if (!stream) return S_FALSE;
      HRESULT hr = m_archive.Open(stream);
      if (hr != S_OK) { m_archive.Close(); return (FAILED(hr) ? hr : S_FALSE); }
      return S_OK;
      COM_TRY_END
    }

    STDMETHODIMP CHandler::Close()
    {
      m_archive.Close();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems)
    {
      if (!numItems) return E_POINTER;
      *numItems = (UInt32)m_archive.items.size();
      return S_OK;
    }

    STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value)
    {
      if (!value) return E_POINTER;
      NCOM::CPropVariant prop;
      if (index < m_archive.items.size()) {
        const auto& it = m_archive.items[index];
        switch (propID) {
        case kpidPath: {
          AString a(it.path.c_str());
          prop = MultiByteToUnicodeString(a, CP_UTF8);
          break;
        }
        case kpidSize: prop = (UInt64)it.size; break;
        case kpidIsDir: prop = it.isFolder; break;
        }
      }
      prop.Detach(value);
      return S_OK;
    }

    STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback)
    {
      COM_TRY_BEGIN
        const auto& items = m_archive.items;
      bool allFiles = (numItems == (UInt32)(Int32)-1);
      if (allFiles) numItems = (UInt32)items.size();
      if (numItems == 0) return S_OK;

      UInt64 total = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        if (idx < items.size()) total += items[idx].size;
      }
      RINOK(extractCallback->SetTotal(total));

      UInt64 done = 0;
      for (UInt32 i = 0; i < numItems; i++) {
        UInt32 idx = allFiles ? i : indices[i];
        RINOK(extractCallback->SetCompleted(&done));
        if (idx >= items.size()) continue;

        Int32 askMode = testMode ? NExtract::NAskMode::kTest : NExtract::NAskMode::kExtract;
        CMyComPtr<ISequentialOutStream> outStream;
        RINOK(extractCallback->GetStream(idx, &outStream, askMode));
        if (!testMode && !outStream) continue;

        RINOK(extractCallback->PrepareOperation(askMode));
        bool hashOk = true;
        HRESULT hr = m_archive.ExtractFile(idx, outStream, extractCallback, done, hashOk);
        if (FAILED(hr)) return hr;
        outStream.Release();
        done += items[idx].size;

        Int32 res = NExtract::NOperationResult::kOK;
        if (hr != S_OK) res = NExtract::NOperationResult::kDataError;
        else if (!hashOk) res = NExtract::NOperationResult::kCRCError;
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

    STDMETHODIMP CHandler::UpdateItems(ISequentialOutStream* outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
    {
      COM_TRY_BEGIN
        if (!outStream || !callback) return E_FAIL;

      SWITCH_FORMAT target = m_archive.GetFormat();
      if (target == SWITCH_FORMAT_UNKNOWN) target = m_defaultFormat;

      switch (target) {
      case SWITCH_FORMAT_NRO: return m_archive.WriteNRO(outStream, numItems, callback, m_alignedHeader);
      case SWITCH_FORMAT_NSP: return m_archive.WriteNSP(outStream, numItems, callback);
      default: return E_NOTIMPL;    // XCI is read-only
      }
      COM_TRY_END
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

    API_FUNC_IsArc IsArc_NRO(const Byte* p, size_t size)
    {
      if (size < 0x14) return k_IsArc_Res_NEED_MORE;
      return memcmp(p + 0x10, "NRO0", 4) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
    }

    API_FUNC_IsArc IsArc_NSP(const Byte* p, size_t size)
    {
      if (size < 4) return k_IsArc_Res_NEED_MORE;
      return memcmp(p, "PFS0", 4) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
    }

    API_FUNC_IsArc IsArc_XCI(const Byte* p, size_t size)
    {
      if (size >= 0x104 && memcmp(p + 0x100, "HEAD", 4) == 0) return k_IsArc_Res_YES;
      if (size < 0x1104) return k_IsArc_Res_NEED_MORE;
      return memcmp(p + 0x1100, "HEAD", 4) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
    }

    static IInArchive* CreateArcIn_NRO() { return new CHandlerNRO(); }
    static IOutArchive* CreateArcOut_NRO() { return new CHandlerNRO(); }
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
      CreateArcIn_NRO,
      CreateArcOut_NRO,
      IsArc_NRO
    };
    struct CRegisterArc_NRO { CRegisterArc_NRO() { RegisterArc(&g_ArcInfo_NRO); } };
    static CRegisterArc_NRO g_RegisterArc_NRO;

    static IInArchive* CreateArcIn_NSP() { return new CHandlerNSP(); }
    static IOutArchive* CreateArcOut_NSP() { return new CHandlerNSP(); }
    static const CArcInfo g_ArcInfo_NSP = {
      0,
      0xE6,
      0,
      0,
      0,
      nullptr,
      "Switch NSP",
      "nsp",
      nullptr,
      CreateArcIn_NSP,
      CreateArcOut_NSP,
      IsArc_NSP
    };
    struct CRegisterArc_NSP { CRegisterArc_NSP() { RegisterArc(&g_ArcInfo_NSP); } };
    static CRegisterArc_NSP g_RegisterArc_NSP;

    static IInArchive* CreateArcIn_XCI() { return new CHandlerXCI(); }
    static const CArcInfo g_ArcInfo_XCI = {
      0,
      0xE7,
      0,
      0,
      0,
      nullptr,
      "Switch XCI",
      "xci",
      nullptr,
      CreateArcIn_XCI,
      nullptr,
      IsArc_XCI
    };
    struct CRegisterArc_XCI { CRegisterArc_XCI() { RegisterArc(&g_ArcInfo_XCI); } };
    static CRegisterArc_XCI g_RegisterArc_XCI;

    static IInArchive* CreateArcIn_NCA() { return new CHandlerNCA(); }
    static const CArcInfo g_ArcInfo_NCA = {
      0,
      0xE8,
      0,
      0,
      0,
      nullptr,
      "Switch NCA",
      "nca",
      nullptr,
      CreateArcIn_NCA,
      nullptr,
      nullptr
    };
    struct CRegisterArc_NCA { CRegisterArc_NCA() { RegisterArc(&g_ArcInfo_NCA); } };
    static CRegisterArc_NCA g_RegisterArc_NCA;

  } // namespace NSwitch
} // namespace NArchive