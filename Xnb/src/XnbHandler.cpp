#define NOMINMAX
#define INITGUID
#include "ComTry.h"
#include "ICoder.h"
#include "MyCom.h"
#include "IArchive.h"
#include "PropVariant.h"
#include "RegisterArc.h"
#include <windows.h>
#include "XnbCore.h"

namespace NArchive {
namespace NXnb {

  static std::wstring getStem(IArchiveOpenCallback* callback)
  {
    std::wstring name;
    if (callback) {
      CMyComPtr<IArchiveOpenVolumeCallback> volume;
      callback->QueryInterface(IID_IArchiveOpenVolumeCallback, (void**)&volume);
      if (volume) {
        NWindows::NCOM::CPropVariant prop;
        if (volume->GetProperty(kpidName, &prop) == S_OK && prop.vt == VT_BSTR)
          name = prop.bstrVal;
      }
    }
    const size_t dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos) name.erase(dot);
    return name.empty() ? L"content" : name;
  }

  static std::wstring widen(const std::string& s, UINT codePage)
  {
    const int n = MultiByteToWideChar(codePage, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return std::wstring();
    std::wstring w(n, 0);
    MultiByteToWideChar(codePage, 0, s.c_str(), -1, &w[0], n);
    w.resize(n - 1);
    return w;
  }

  static std::string narrow(const std::wstring& w)
  {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &s[0], n, nullptr, nullptr);
    s.resize(n - 1);
    return s;
  }

  class CHandler :
    public IInArchive,
    public CMyUnknownImp
  {
  public:
    CHandler() {}

    MY_UNKNOWN_IMP1(IInArchive)
    INTERFACE_IInArchive(override)

  private:
    std::vector<xnb::Item> _items;
    UInt64 _fileSize = 0;
  };

  STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /*maxCheckStartPosition*/, IArchiveOpenCallback* callback) MY_NO_THROW_DECL_ONLY
  {
    try
    {
      Close();

      UInt64 size = 0;
      RINOK(inStream->Seek(0, STREAM_SEEK_END, &size));
      if (size < 10 || size > xnb::kMaxSize) {
        return S_FALSE;
      }
      RINOK(inStream->Seek(0, STREAM_SEEK_SET, nullptr));

      xnb::Bytes file(static_cast<size_t>(size));
      size_t done = 0;
      while (done < file.size())
      {
        UInt32 got = 0;
        RINOK(inStream->Read(file.data() + done, static_cast<UInt32>(file.size() - done), &got));
        if (got == 0) {
          return S_FALSE;
        }
        done += got;
      }

      if (!xnb::extract(file, narrow(getStem(callback)), _items)) {
        return S_FALSE;
      }

      _fileSize = size;
      return S_OK;
    }
    catch (...)
    {
      Close();
      return E_OUTOFMEMORY;
    }
  }

  STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
  {
    _items.clear();
    _fileSize = 0;
    return S_OK;
  }

  STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
  {
    *numItems = static_cast<UInt32>(_items.size());
    return S_OK;
  }

  static constexpr const PROPID kProps[] =
  {
      kpidPath,
      kpidSize,
      kpidPackSize
  };

  static constexpr const PROPID kArcProps[] =
  {
      kpidPhySize
  };

  IMP_IInArchive_Props
  IMP_IInArchive_ArcProps

  STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
    NWindows::NCOM::CPropVariant prop;
    if (propID == kpidPhySize)
      prop = _fileSize;
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
    if (index >= _items.size()) {
      return E_INVALIDARG;
    }

    NWindows::NCOM::CPropVariant prop;
    switch (propID)
    {
    case kpidPath:
      prop = widen(_items[index].name, CP_UTF8).c_str();
      break;
    case kpidSize:
    case kpidPackSize:
      prop = static_cast<UInt64>(_items[index].data.size());
      break;
    }
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
    const bool allFilesMode = numItems == (UInt32)(Int32)-1;
    if (allFilesMode) numItems = static_cast<UInt32>(_items.size());

    UInt64 total = 0;
    for (UInt32 i = 0; i < numItems; i++) {
      const UInt32 index = allFilesMode ? i : indices[i];
      if (index >= _items.size()) return E_INVALIDARG;
      total += _items[index].data.size();
    }
    RINOK(extractCallback->SetTotal(total));

    const Int32 askMode = testMode ? NArchive::NExtract::NAskMode::kTest : NArchive::NExtract::NAskMode::kExtract;

    UInt64 completed = 0;
    for (UInt32 i = 0; i < numItems; i++) {
      const UInt32 index = allFilesMode ? i : indices[i];
      const xnb::Bytes& data = _items[index].data;
      RINOK(extractCallback->SetCompleted(&completed));
      completed += data.size();

      CMyComPtr<ISequentialOutStream> outStream;
      RINOK(extractCallback->GetStream(index, &outStream, askMode));
      if (!testMode && !outStream) continue;

      RINOK(extractCallback->PrepareOperation(askMode));

      Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
      size_t done = 0;
      while (outStream && done < data.size())
      {
        UInt32 written = 0;
        const HRESULT hr = outStream->Write(data.data() + done, static_cast<UInt32>(data.size() - done), &written);
        if (hr != S_OK || written == 0)
        {
          opRes = NArchive::NExtract::NOperationResult::kDataError;
          break;
        }
        done += written;
      }

      outStream.Release();
      RINOK(extractCallback->SetOperationResult(opRes));
    }
    return S_OK;
    COM_TRY_END
  }

  static constexpr const Byte k_Signature[] = { 'X', 'N', 'B' };

  API_FUNC_IsArc IsArc_Xnb(const Byte* p, size_t size)
  {
    if (size < 6)
      return k_IsArc_Res_NEED_MORE;
    if (p[0] != 'X' || p[1] != 'N' || p[2] != 'B' || (p[4] != 4 && p[4] != 5))
      return k_IsArc_Res_NO;
    return k_IsArc_Res_YES;
  }

  REGISTER_ARC_I(
    "Xnb", "xnb", 0, 0xAD,
    k_Signature,
    0,
    NArcInfoFlags::kPureStartOpen,
    IsArc_Xnb,
    0
  )

}  // namespace NXnb
}  // namespace NArchive
