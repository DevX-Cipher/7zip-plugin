#define INITGUID
#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "ProgressUtils.h"
#include "RegisterArc.h"
#include "StreamUtils.h"
#include "PropVariant.h"
#include "UTFConvert.h"
#include "MyBuffer.h"
#include "MyString.h"
#include "MyVector.h"
#include "log.h"
#include "UnityParse.h"

namespace NUnity {

  class CMemInStream :
    public IInStream,
    public CMyUnknownImp
  {
  public:
    CByteBuffer Buf;
    UInt64 Pos = 0;

    MY_UNKNOWN_IMP1(IInStream)

      STDMETHOD(Read)(void* data, UInt32 size, UInt32* processed)
    {
      size_t n = 0;
      if (Pos < Buf.Size())
      {
        n = Buf.Size() - (size_t)Pos;
        if (n > size)
          n = size;
        memcpy(data, (const Byte*)Buf + (size_t)Pos, n);
        Pos += n;
      }
      if (processed)
        *processed = (UInt32)n;
      return S_OK;
    }

    STDMETHOD(Seek)(Int64 offset, UInt32 origin, UInt64* newPos)
    {
      if (origin == STREAM_SEEK_CUR)
        offset += (Int64)Pos;
      else if (origin == STREAM_SEEK_END)
        offset += (Int64)Buf.Size();
      else if (origin != STREAM_SEEK_SET)
        return E_INVALIDARG;
      if (offset < 0)
        return E_INVALIDARG;
      Pos = (UInt64)offset;
      if (newPos)
        *newPos = Pos;
      return S_OK;
    }
  };

  class CReader
  {
  public:
    std::vector<CEntry> Items;
    UInt64 FileSize = 0;
    bool Bundle = false;

    void Clear()
    {
      Items.clear();
      _blocks.clear();
      _cache.clear();
      _cached = (size_t)-1;
      _stream.Release();
      _streams.clear();
      _window.clear();
      FileSize = 0;
      Bundle = false;
    }

    HRESULT Open(IInStream* stream, IArchiveOpenCallback* callback)
    {
      Clear();
      _stream = stream;
      RINOK(stream->Seek(0, STREAM_SEEK_END, &FileSize));
      const ReadFunc read = [this](uint64_t off, void* data, size_t size) { return ReadAt(off, data, size); };

      Byte magic[8];
      if (!ReadAt(0, magic, 8))
        return S_FALSE;
      Bundle = memcmp(magic, "UnityFS", 8) == 0;
      const bool ok = Bundle
        ? ParseBundle(read, FileSize, _blocks, Items)
        : ParseAssets(read, FileSize, Items);
      if (!ok)
      {
        logDebug(L"Unity: parse failed (%s)", Bundle ? L"UnityFS" : L"SerializedFile");
        return S_FALSE;
      }
      if (!Bundle)
        ResolveTextures(callback);
      logDebug(L"Unity: %u items, %u blocks", (unsigned)Items.size(), (unsigned)_blocks.size());
      return S_OK;
    }

    HRESULT Extract(const CEntry& e, ISequentialOutStream* out)
    {
      if (e.isText)
        return out ? WriteStream(out, e.text.data(), e.text.size()) : S_OK;
      if (e.isTexture)
        return ExtractTexture(e, out);
      if (e.isMesh)
      {
        std::string obj;
        if (!MeshToObj(e.mesh, obj))
          return S_FALSE;
        return out ? WriteStream(out, obj.data(), obj.size()) : S_OK;
      }
      if (!e.source.empty())
      {
        IInStream* source = Opened(e.source);
        if (!source)
          return S_FALSE;
        RINOK(source->Seek((Int64)e.offset, STREAM_SEEK_SET, NULL));
        CByteBuffer chunk(1 << 20);
        for (uint64_t done = 0; done < e.size;)
        {
          const size_t n = (size_t)std::min<uint64_t>(e.size - done, chunk.Size());
          RINOK(ReadStream_FALSE(source, chunk, n));
          if (out)
          {
            RINOK(WriteStream(out, chunk, n));
          }
          done += n;
        }
        return S_OK;
      }
      if (!Bundle)
      {
        CByteBuffer chunk(1 << 20);
        for (uint64_t done = 0; done < e.size;)
        {
          const size_t n = (size_t)std::min<uint64_t>(e.size - done, chunk.Size());
          if (!ReadAt(e.offset + done, chunk, n))
            return S_FALSE;
          if (out)
          {
            RINOK(WriteStream(out, chunk, n));
          }
          done += n;
        }
        return S_OK;
      }

      const uint64_t end = e.offset + e.size;
      size_t i = std::upper_bound(_blocks.begin(), _blocks.end(), e.offset,
        [](uint64_t off, const CBlock& b) { return off < b.off + b.size; }) - _blocks.begin();
      for (; i < _blocks.size() && _blocks[i].off < end; i++)
      {
        const CBlock& b = _blocks[i];
        const HRESULT res = LoadBlock(i);
        if (res != S_OK)
          return res;
        const uint64_t from = std::max<uint64_t>(e.offset, b.off);
        const uint64_t to = std::min<uint64_t>(end, b.off + b.size);
        if (out && to > from)
        {
          RINOK(WriteStream(out, _cache.data() + (size_t)(from - b.off), (size_t)(to - from)));
        }
      }
      return S_OK;
    }

  private:
    CMyComPtr<IInStream> _stream;
    std::vector<CBlock> _blocks;
    std::vector<uint8_t> _cache;
    size_t _cached = (size_t)-1;

    struct CStreamFile
    {
      std::string name;
      CMyComPtr<IInStream> stream;
      UInt64 size = 0;
    };

    std::vector<CStreamFile> _streams;   
    std::vector<uint8_t> _window;
    uint64_t _windowOff = 0;

    const CStreamFile* FindStream(IArchiveOpenCallback* callback, const std::string& name)
    {
      for (const CStreamFile& f : _streams)
        if (f.name == name)
          return f.stream ? &f : NULL;

      CStreamFile f;
      f.name = name;
      CMyComPtr<IArchiveOpenVolumeCallback> volumes;
      if (callback)
        callback->QueryInterface(IID_IArchiveOpenVolumeCallback, (void**)&volumes);
      if (volumes)
      {
        UString wide;
        ConvertUTF8ToUnicode(AString(name.c_str()), wide);
        if (volumes->GetStream(wide, &f.stream) != S_OK
          || !f.stream || f.stream->Seek(0, STREAM_SEEK_END, &f.size) != S_OK)
          f.stream.Release();
      }
      if (!f.stream)
        logDebug(L"Unity: stream file not found, those textures stay .dat");
      _streams.push_back(f);
      return f.stream ? &_streams.back() : NULL;
    }

    IInStream* Opened(const std::string& name)
    {
      for (const CStreamFile& f : _streams)
        if (f.name == name)
          return f.stream;
      return NULL;
    }

    bool MeshToObj(const CMesh& m, std::string& obj)
    {
      IInStream* source = m.stream.empty() ? (IInStream*)_stream : Opened(m.stream);
      if (!source || m.indexSize > (1u << 28) || m.dataSize > (1u << 28))
        return false;
      std::vector<uint8_t> idx((size_t)m.indexSize), data((size_t)m.dataSize);
      if (!ReadAt(m.indexAt, idx.data(), idx.size())
        || source->Seek((Int64)m.dataAt, STREAM_SEEK_SET, NULL) != S_OK
        || ReadStream_FALSE(source, data.data(), data.size()) != S_OK)
        return false;
      return BuildObj(m, idx.data(), idx.size(), data.data(), data.size(), obj);
    }

    const char* MeshProblem(IArchiveOpenCallback* callback, const CMesh& m)
    {
      if (!m.stream.empty())
      {
        const CStreamFile* f = FindStream(callback, m.stream);
        if (!f || m.dataAt > f->size || m.dataSize > f->size - m.dataAt)
          return ".noress";
      }
      if (m.channels.empty() || m.channels[0].dim < 3)
        return ".nopositions";
      for (const CSubMesh& s : m.subs)
        if (s.topology == 0 && s.count >= 3)
          return NULL;
      return ".notriangles";
    }

    void ResolveTextures(IArchiveOpenCallback* callback)
    {
      for (CEntry& e : Items)
      {
        if (e.isMesh)
        {
          const char* problem = e.mesh.text.empty() ? MeshProblem(callback, e.mesh) : NULL;
          if (problem)
          {
            e.path.insert(e.path.size() - 4, problem);
            e.isMesh = false;
          }
          else
            e.path.replace(e.path.size() - 4, 4, e.mesh.text.empty() ? ".obj" : ".mtl");
          continue;
        }

        if (!e.source.empty())
        {
          const CStreamFile* f = FindStream(callback, e.source);
          if (f && e.srcOffset <= f->size && e.srcSize <= f->size - e.srcOffset)
          {
            e.offset = e.srcOffset;
            e.size = e.srcSize;
            e.path.replace(e.path.size() - 4, 4, ".fsb");
          }
          else
            e.source.clear();
          continue;
        }

        if (!e.tex.size)
          continue;
        if (!e.tex.stream.empty())
        {
          const CStreamFile* f = FindStream(callback, e.tex.stream);
          if (!f || e.tex.offset > f->size || e.tex.size > f->size - e.tex.offset)
          {
            e.path.insert(e.path.size() - 4, ".noress");
            continue;
          }
        }

        if (!IsDdsSupported(e.tex.format)
          || e.tex.width == 0 || e.tex.height == 0
          || e.tex.size < MipSize(e.tex.format, e.tex.width, e.tex.height))
          continue;

        UseDds(e);
      }
    }
    
    HRESULT ExtractTexture(const CEntry& e, ISequentialOutStream* out)
    {
      IInStream* source = nullptr;
      if (e.tex.stream.empty())
        source = _stream;
      else
        for (const CStreamFile& f : _streams)
          if (f.name == e.tex.stream)
          {
            source = f.stream;
            break;
          }

      if (!source || e.tex.size == 0 || e.tex.size > (1u << 30))
        return S_FALSE;

      std::vector<uint8_t> pixels((size_t)e.tex.size), dds;
      RINOK(source->Seek((Int64)e.tex.offset, STREAM_SEEK_SET, NULL));
      RINOK(ReadStream_FALSE(source, pixels.data(), pixels.size()));

      if (!MakeDds(e.tex, pixels.data(), pixels.size(), dds))
        return S_FALSE;

      if (!out)
        return S_OK;
      return WriteStream(out, dds.data(), dds.size());
    }

    bool ReadDirect(uint64_t off, void* data, size_t size)
    {
      return _stream->Seek((Int64)off, STREAM_SEEK_SET, NULL) == S_OK
        && ReadStream_FALSE(_stream, data, size) == S_OK;
    }

    bool ReadAt(uint64_t off, void* data, size_t size)
    {
      const size_t kWindow = 1 << 16;
      if (size >= kWindow)
        return ReadDirect(off, data, size);
      if (off < _windowOff || off + size > _windowOff + _window.size())
      {
        if (off > FileSize || size > FileSize - off)
          return false;
        _window.resize((size_t)std::min<uint64_t>(kWindow, FileSize - off));
        _windowOff = off;
        if (!ReadDirect(off, _window.data(), _window.size()))
        {
          _window.clear();
          return false;
        }
      }
      if (size)
        memcpy(data, _window.data() + (size_t)(off - _windowOff), size);
      return true;
    }

    HRESULT LoadBlock(size_t i)
    {
      if (_cached == i)
        return S_OK;
      const CBlock& b = _blocks[i];
      if (b.method > 3 || b.size > kMaxSize || b.packSize > kMaxSize)
      {
        logDebug(L"Unity: block %u uses unsupported method %u or is too large", (unsigned)i, b.method);
        return E_NOTIMPL;
      }
      _cached = (size_t)-1;
      std::vector<uint8_t> src(b.packSize);
      _cache.resize(b.size);
      if (!ReadAt(b.packOff, src.data(), src.size())
        || !Unpack(b.method, src.data(), src.size(), _cache.data(), _cache.size()))
      {
        logDebug(L"Unity: block %u failed to decompress (method %u)", (unsigned)i, b.method);
        return S_FALSE;
      }
      _cached = i;
      return S_OK;
    }
  };

  class CBufOutStream :
    public ISequentialOutStream,
    public CMyUnknownImp
  {
  public:
    Byte* Data = NULL;
    size_t Size = 0, Pos = 0;

    MY_UNKNOWN_IMP1(ISequentialOutStream)

      STDMETHOD(Write)(const void* data, UInt32 size, UInt32* processed)
    {
      size_t n = Size - Pos;
      if (n > size)
        n = size;
      if (n)
        memcpy(Data + Pos, data, n);
      Pos += n;
      if (processed)
        *processed = (UInt32)n;
      return n || !size ? S_OK : E_FAIL;
    }
  };

  class CHandler :
    public IInArchive,
    public IInArchiveGetStream,
    public CMyUnknownImp
  {
  public:
    MY_UNKNOWN_IMP2(IInArchive, IInArchiveGetStream)
      INTERFACE_IInArchive(override)

      STDMETHOD(GetStream)(UInt32 index, ISequentialInStream** stream) override;

  private:
    CReader _reader;
  };

  static const PROPID kProps[] =
  {
    kpidPath,
    kpidSize
  };

  static const PROPID kArcProps[] =
  {
    kpidPhySize
  };

  IMP_IInArchive_Props
    IMP_IInArchive_ArcProps

    STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64*, IArchiveOpenCallback* callback) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
      Close();
    const HRESULT res = _reader.Open(inStream, callback);
    if (res != S_OK)
      _reader.Clear();
    return res;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
  {
    _reader.Clear();
    return S_OK;
  }

  STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
  {
    *numItems = (UInt32)_reader.Items.size();
    return S_OK;
  }

  STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
      NWindows::NCOM::CPropVariant prop;
    if (propID == kpidPhySize)
      prop = _reader.FileSize;
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
      if (index >= _reader.Items.size())
        return E_INVALIDARG;
    const CEntry& item = _reader.Items[index];
    NWindows::NCOM::CPropVariant prop;
    switch (propID)
    {
    case kpidPath:
    {
      UString path;
      ConvertUTF8ToUnicode(AString(item.path.c_str()), path);
      for (unsigned i = 0; i < path.Len(); i++)
        if (path[i] == L'/')
          path.ReplaceOneCharAtPos(i, WCHAR_PATH_SEPARATOR);
      prop = path;
      break;
    }
    case kpidSize: if (!item.isMesh) prop = (UInt64)item.size; break;
    }
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
  {
    COM_TRY_BEGIN
      const bool all = (numItems == (UInt32)(Int32)-1);
    if (all)
      numItems = (UInt32)_reader.Items.size();
    if (numItems == 0)
      return S_OK;

    UInt64 total = 0;
    for (UInt32 i = 0; i < numItems; i++)
      total += _reader.Items[all ? i : indices[i]].size;
    RINOK(extractCallback->SetTotal(total));

    CLocalProgress* lps = new CLocalProgress;
    CMyComPtr<ICompressProgressInfo> progress = lps;
    lps->Init(extractCallback, false);

    const Int32 askMode = testMode ?
      NArchive::NExtract::NAskMode::kTest :
      NArchive::NExtract::NAskMode::kExtract;
    UInt64 done = 0;

    for (UInt32 i = 0; i < numItems; i++)
    {
      lps->InSize = lps->OutSize = done;
      RINOK(lps->SetCur());

      const UInt32 index = all ? i : indices[i];
      const CEntry& item = _reader.Items[index];
      CMyComPtr<ISequentialOutStream> outStream;
      RINOK(extractCallback->GetStream(index, &outStream, askMode));
      done += item.size;
      if (!testMode && !outStream)
        continue;
      RINOK(extractCallback->PrepareOperation(askMode));

      const HRESULT res = _reader.Extract(item, outStream);
      Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
      if (res == S_FALSE)
        opRes = NArchive::NExtract::NOperationResult::kDataError;
      else if (res == E_NOTIMPL)
        opRes = NArchive::NExtract::NOperationResult::kUnsupportedMethod;
      else
      {
        RINOK(res);
      }
      outStream.Release();
      RINOK(extractCallback->SetOperationResult(opRes));
    }
    return S_OK;
    COM_TRY_END
  }

  STDMETHODIMP CHandler::GetStream(UInt32 index, ISequentialInStream** stream)
  {
    COM_TRY_BEGIN
      * stream = NULL;
    if (index >= _reader.Items.size())
      return E_INVALIDARG;
    const CEntry& item = _reader.Items[index];
    if (item.isMesh || item.size > kMaxSize)
      return E_NOTIMPL;
    CMemInStream* spec = new CMemInStream;
    CMyComPtr<ISequentialInStream> result = spec;
    spec->Buf.Alloc((size_t)item.size);
    CBufOutStream* outSpec = new CBufOutStream;
    CMyComPtr<ISequentialOutStream> out = outSpec;
    outSpec->Data = spec->Buf;
    outSpec->Size = (size_t)item.size;
    const HRESULT res = _reader.Extract(item, out);
    if (res != S_OK)
      return res;
    *stream = result.Detach();
    return S_OK;
    COM_TRY_END
  }

  static const Byte k_Signature[] = {
    8, 'U','n','i','t','y','F','S',0,
    8, 0,0,0,0,0,0,0,0 };

  API_FUNC_IsArc IsArc_Unity(const Byte* p, size_t size)
  {
    if (size < 48)
      return k_IsArc_Res_NEED_MORE;
    if (memcmp(p, "UnityFS", 8) == 0)
      return k_IsArc_Res_YES;
    CHeader h;
    return ParseHeader(p, size, (uint64_t)-1, h) ? k_IsArc_Res_YES : k_IsArc_Res_NO;
  }

  REGISTER_ARC_I(
    "Unity", "unity3d bundle assets ab", 0, 0xAE,
    k_Signature,
    0,
    NArcInfoFlags::kMultiSignature,
    IsArc_Unity,
    0
  )
}