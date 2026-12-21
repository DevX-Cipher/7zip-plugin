#define INITGUID
#include "ComTry.h"
#include "ICoder.h"
#include "MyCom.h"
#include "IArchive.h"
#include "PropVariant.h"
#include "RegisterArc.h"
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

  using Bytes = std::vector<uint8_t>;

  const size_t kMaxFileSize = 1u << 30;   
  const size_t kMaxItems = 1u << 20;

  struct Item { std::string name; size_t offset; size_t size; };


  bool has(const Bytes& f, size_t o, size_t n)
  {
    return o <= f.size() && n <= f.size() - o;
  }

  uint32_t get32(const Bytes& f, size_t o, bool big = false)
  {
    if (!has(f, o, 4)) return 0;
    const uint32_t a = f[o], b = f[o + 1], c = f[o + 2], d = f[o + 3];
    return big ? (a << 24) | (b << 16) | (c << 8) | d
               : (d << 24) | (c << 16) | (b << 8) | a;
  }

  struct BitReader
  {
    const uint8_t* p;
    size_t size, pos;
    uint32_t buf = 0;
    int count = 0;
    bool ok = true;

    uint32_t get(int n)
    {
      while (count < n) {
        if (pos >= size) { ok = false; return 0; }
        buf |= static_cast<uint32_t>(p[pos++]) << count;
        count += 8;
      }
      const uint32_t v = buf & ((1u << n) - 1);
      buf >>= n;
      count -= n;
      return v;
    }
  };

  struct Huffman
  {
    uint16_t counts[16] = {};
    uint16_t symbols[288] = {};

    void build(const uint8_t* lengths, int n)
    {
      std::memset(counts, 0, sizeof(counts));
      for (int i = 0; i < n; i++) counts[lengths[i]]++;
      counts[0] = 0;
      uint16_t next[16] = {};
      for (int i = 1; i < 16; i++) next[i] = static_cast<uint16_t>(next[i - 1] + counts[i - 1]);
      for (int i = 0; i < n; i++)
        if (lengths[i]) symbols[next[lengths[i]]++] = static_cast<uint16_t>(i);
    }

    int decode(BitReader& in) const
    {
      int code = 0, first = 0, index = 0;
      for (int len = 1; len < 16; len++) {
        code |= static_cast<int>(in.get(1));
        if (!in.ok) return -1;
        const int n = counts[len];
        if (code - first < n) return symbols[index + code - first];
        index += n;
        first = (first + n) << 1;
        code <<= 1;
      }
      return -1;
    }
  };

  bool inflateRaw(const uint8_t* src, size_t srcSize, Bytes& out)
  {
    static const uint16_t lenBase[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
    static const uint8_t lenExtra[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
    static const uint16_t distBase[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
    static const uint8_t distExtra[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
    static const uint8_t order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };

    BitReader in{ src, srcSize, 0 };
    size_t d = 0;
    uint32_t last = 0;
    do {
      last = in.get(1);
      const uint32_t type = in.get(2);
      if (!in.ok || type == 3) return false;

      if (type == 0) {
        in.buf = 0;
        in.count = 0;
        const uint32_t len = in.get(16);
        const uint32_t check = in.get(16);
        if (!in.ok || (len ^ 0xFFFF) != check) return false;
        if (len > in.size - in.pos || len > out.size() - d) return false;
        if (len) std::memcpy(out.data() + d, in.p + in.pos, len);
        in.pos += len;
        d += len;
        continue;
      }

      Huffman lit, dist;
      uint8_t lengths[320] = {};
      if (type == 1) {
        for (int i = 0; i < 288; i++)
          lengths[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        lit.build(lengths, 288);
        std::memset(lengths, 5, 30);
        dist.build(lengths, 30);
      }
      else {
        const int nlit = static_cast<int>(in.get(5)) + 257;
        const int ndist = static_cast<int>(in.get(5)) + 1;
        const int ncode = static_cast<int>(in.get(4)) + 4;
        if (nlit > 286 || ndist > 30) return false;

        uint8_t codeLengths[19] = {};
        for (int i = 0; i < ncode; i++)
          codeLengths[order[i]] = static_cast<uint8_t>(in.get(3));
        Huffman code;
        code.build(codeLengths, 19);

        for (int i = 0; i < nlit + ndist;) {
          const int sym = code.decode(in);
          if (sym < 0) return false;
          if (sym < 16) { lengths[i++] = static_cast<uint8_t>(sym); continue; }
          uint8_t value = 0;
          int repeat;
          if (sym == 16) {
            if (i == 0) return false;
            value = lengths[i - 1];
            repeat = 3 + static_cast<int>(in.get(2));
          }
          else if (sym == 17) repeat = 3 + static_cast<int>(in.get(3));
          else repeat = 11 + static_cast<int>(in.get(7));
          if (i + repeat > nlit + ndist) return false;
          while (repeat--) lengths[i++] = value;
        }
        lit.build(lengths, nlit);
        dist.build(lengths + nlit, ndist);
      }

      for (;;) {
        int sym = lit.decode(in);
        if (sym < 0) return false;
        if (sym == 256) break;
        if (sym < 256) {
          if (d >= out.size()) return false;
          out[d++] = static_cast<uint8_t>(sym);
          continue;
        }
        sym -= 257;
        if (sym >= 29) return false;
        size_t len = lenBase[sym] + in.get(lenExtra[sym]);
        const int ds = dist.decode(in);
        if (ds < 0 || ds >= 30) return false;
        const size_t back = distBase[ds] + in.get(distExtra[ds]);
        if (!in.ok || back > d || len > out.size() - d) return false;
        for (; len; len--, d++)
          out[d] = out[d - back];
      }
    } while (!last);

    return in.ok && d == out.size();
  }

  bool appendZlib(const uint8_t* src, size_t srcSize, size_t size, Bytes& out)
  {
    if (srcSize < 2 || (src[0] & 0x0F) != 8 || ((src[0] << 8) | src[1]) % 31 != 0 || (src[1] & 0x20))
      return false;
    if (size > kMaxFileSize || out.size() > kMaxFileSize - size) return false;
    Bytes part(size);
    if (!inflateRaw(src + 2, srcSize - 2, part)) return false;
    out.insert(out.end(), part.begin(), part.end());
    return true;
  }

  bool unhuffboh(const uint8_t* src, size_t srcSize, Bytes& out)
  {
    if (srcSize < 8 + 300) return false;
    const uint8_t* dict = src + 8;
    const uint8_t* symbols = dict + 44;

    uint16_t table[2048] = {};           
    uint32_t code = 0;                   
    int sym = 255;
    bool complete = false;
    for (int len = 1; len <= 11 && !complete; len++) {
      const uint8_t* c = dict + (len - 1) * 4;
      const uint32_t count = c[0] | (c[1] << 8) | (c[2] << 16) | (static_cast<uint32_t>(c[3]) << 24);
      for (uint32_t k = 0; k < count && !complete; k++) {
        const uint16_t entry = sym >= 0 ? static_cast<uint16_t>((symbols[sym--] << 8) | len) : 0xFF;
        for (uint32_t p = code; p < 2048; p += 1u << len)
          table[p] = entry;
        uint32_t bit = 1u << (len - 1);
        while (bit && (code & bit)) { code ^= bit; bit >>= 1; }
        if (bit) code |= bit;
        else complete = true;
      }
    }

    const uint8_t* bits = src + 308;
    const size_t numBytes = srcSize - 308;
    size_t pos = 0;
    for (uint8_t& b : out) {
      const size_t at = pos >> 3;
      uint32_t window = 0;
      for (int i = 0; i < 3; i++)
        if (at + i < numBytes) window |= static_cast<uint32_t>(bits[at + i]) << (i * 8);
      const uint16_t entry = table[(window >> (pos & 7)) & 0x7FF];
      const unsigned len = entry & 0xFF;
      if (len == 0 || len > 11) return false;
      pos += len;
      if (pos > numBytes * 8 + 32) return false;   
      b = static_cast<uint8_t>(entry >> 8);
    }
    return true;
  }

  bool isMagic(const Bytes& f, const char* magic)
  {
    return f.size() >= 8 && std::memcmp(f.data(), magic, 8) == 0;
  }

  bool unpackOuter(Bytes& data)
  {
    if (isMagic(data, "Asura   "))
      return true;

    Bytes out;
    if (isMagic(data, "AsuraCmp")) {
      const bool big = get32(data, 8) > data.size();
      const size_t size = get32(data, 12, big);
      if (size < 8 || size > kMaxFileSize) return false;
      out.resize(size);
      if (!unhuffboh(data.data() + 8, data.size() - 8, out)) return false;
    }
    else if (isMagic(data, "AsuraZlb")) {
      if (data.size() < 22) return false;
      const bool big = get32(data, 12) > data.size();
      if (!appendZlib(data.data() + 20, data.size() - 20, get32(data, 16, big), out))
        return false;
    }
    else if (isMagic(data, "AsuraZbb")) {
      const bool big = get32(data, 16) > data.size();
      const size_t fullSize = get32(data, 12, big);
      size_t pos = 16;
      while (out.size() < fullSize) {
        if (!has(data, pos, 8)) return false;
        const size_t zsize = get32(data, pos, big);
        const size_t size = get32(data, pos + 4, big);
        pos += 8;
        if (size == 0 || !has(data, pos, zsize)) return false;
        if (!appendZlib(data.data() + pos, zsize, size, out)) return false;
        pos += zsize;
      }
    }
    else
      return false;   

    data.swap(out);
    return isMagic(data, "Asura   ");
  }

  std::string cleanName(const std::string& in)
  {
    std::string out, part;
    for (size_t i = 0; i <= in.size(); i++) {
      const char c = i < in.size() ? in[i] : '/';
      if (c != '/' && c != '\\') {
        const bool bad = static_cast<uint8_t>(c) < 32 || std::strchr(":*?\"<>|", c);
        part += bad ? '_' : c;
        continue;
      }
      if (!part.empty() && part != "." && part != "..") {
        if (!out.empty()) out += '\\';
        out += part;
      }
      part.clear();
    }
    return out.empty() ? "unnamed" : out;
  }

  void addItem(const Bytes& f, std::vector<Item>& items,
    const std::string& name, size_t offset, size_t size)
  {
    if (has(f, offset, size) && items.size() < kMaxItems)
      items.push_back({ cleanName(name), offset, size });
  }

  void parseRscf(const Bytes& f, size_t chunk, size_t chunkSize, bool big,
    std::vector<Item>& items)
  {
    const size_t end = chunk + chunkSize;
    size_t p = chunk + 28;                        
    if (p > end) return;
    const size_t size = get32(f, chunk + 24, big);
    std::string name;
    while (p < end && f[p]) name += static_cast<char>(f[p++]);
    if (size > chunkSize) return;
    addItem(f, items, name, end - size, size);    
  }

  void parseAsts(const Bytes& f, size_t chunk, uint32_t version, bool big,
    std::vector<Item>& items)
  {
    size_t p = chunk + 16;
    if (!has(f, p, 4)) return;
    const uint32_t files = get32(f, p, big);
    p += 4;

    bool notArchived = false;                     
    if (version >= 2 && p < f.size() && f[p] <= 1)
      notArchived = f[p++] != 0;

    for (uint32_t i = 0; i < files; i++) {
      std::string name;
      bool ended = false;
      while (!ended) {
        if (!has(f, p, 4) || name.size() > 1024) return;
        for (int k = 0; k < 4; k++, p++) {
          if (!f[p]) ended = true;
          if (!ended) name += static_cast<char>(f[p]);
        }
      }

      if (!has(f, p, 5)) return;
      p += 1;                                     
      const size_t size = get32(f, p, big);
      p += 4;

      size_t offset = p;
      if (version != 0) {
        if (!has(f, p, 4)) return;
        offset = get32(f, p, big);                
        p += 4;
      }
      if (!notArchived)
        addItem(f, items, name, offset, size);
      if (version == 0) {
        if (!has(f, p, size)) return;
        p += size;
      }
    }
  }

  bool parseChunks(const Bytes& f, std::vector<Item>& items)
  {
    if (!isMagic(f, "Asura   ") || f.size() < 24) return false;

    const bool big = static_cast<uint64_t>(get32(f, 12)) + 8 > f.size();

    size_t pos = 8;
    for (unsigned x = 0; pos + 16 < f.size() && items.size() < kMaxItems; x++) {
      const std::string tag(f.begin() + pos, f.begin() + pos + 4);
      const size_t size = get32(f, pos + 4, big);
      const uint32_t version = get32(f, pos + 8, big);
      if (size < 16 || size > f.size() - pos) break;   

      if (tag == "RSCF")
        parseRscf(f, pos, size, big, items);
      else if (tag == "ASTS")
        parseAsts(f, pos, version, big, items);
      else
        addItem(f, items, tag + "_chunk/" + std::to_string(x) + ".dat", pos + 16, size - 16);
      pos += size;
    }
    return !items.empty();
  }
}  // namespace


class CHandler :
  public IInArchive,
  public CMyUnknownImp
{
public:
  CHandler() {}

  MY_UNKNOWN_IMP1(IInArchive)
    INTERFACE_IInArchive(override)

private:
  Bytes _data;                 
  std::vector<Item> _items;
  UInt64 _fileSize = 0;
};

static HRESULT ReadExact(IInStream* stream, uint8_t* dest, size_t size)
{
  while (size)
  {
    UInt32 got = 0;
    const UInt32 want = size > (1u << 20) ? (1u << 20) : static_cast<UInt32>(size);
    RINOK(stream->Read(dest, want, &got));
    if (got == 0)
      return S_FALSE;
    dest += got;
    size -= got;
  }
  return S_OK;
}

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /*maxCheckStartPosition*/, IArchiveOpenCallback* /*callback*/) MY_NO_THROW_DECL_ONLY
{
  try
  {
    Close();

    UInt64 size = 0;
    RINOK(inStream->Seek(0, STREAM_SEEK_END, &size));
    if (size < 24 || size > kMaxFileSize)
      return S_FALSE;
    RINOK(inStream->Seek(0, STREAM_SEEK_SET, nullptr));

    uint8_t magic[5];
    HRESULT hr = ReadExact(inStream, magic, sizeof(magic));
    if (hr != S_OK)
      return hr;
    if (std::memcmp(magic, "Asura", 5) != 0)
      return S_FALSE;

    Bytes file(static_cast<size_t>(size));
    std::memcpy(file.data(), magic, sizeof(magic));
    hr = ReadExact(inStream, file.data() + sizeof(magic), file.size() - sizeof(magic));
    if (hr != S_OK)
      return hr;

    if (!unpackOuter(file) || !parseChunks(file, _items))
    {
      Close();
      return S_FALSE;
    }

    _data.swap(file);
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
  Bytes().swap(_data);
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
  if (index >= _items.size())
    return E_INVALIDARG;
  const Item& item = _items[index];

  NWindows::NCOM::CPropVariant prop;
  switch (propID)
  {
  case kpidPath:
  {
    const int len = MultiByteToWideChar(CP_ACP, 0, item.name.c_str(), -1, nullptr, 0);
    if (len <= 0)
      return E_FAIL;
    std::vector<wchar_t> wide(len);
    MultiByteToWideChar(CP_ACP, 0, item.name.c_str(), -1, wide.data(), len);
    prop = wide.data();
    break;
  }
  case kpidSize:
  case kpidPackSize:
    prop = static_cast<UInt64>(item.size);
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
  if (allFilesMode)
    numItems = static_cast<UInt32>(_items.size());
  if (numItems == 0)
    return S_OK;

  UInt64 total = 0;
  for (UInt32 i = 0; i < numItems; i++)
  {
    const UInt32 index = allFilesMode ? i : indices[i];
    if (index >= _items.size())
      return E_INVALIDARG;
    total += _items[index].size;
  }
  RINOK(extractCallback->SetTotal(total));

  const Int32 askMode = testMode ? NArchive::NExtract::NAskMode::kTest : NArchive::NExtract::NAskMode::kExtract;
  UInt64 completed = 0;

  for (UInt32 i = 0; i < numItems; i++)
  {
    RINOK(extractCallback->SetCompleted(&completed));

    const UInt32 index = allFilesMode ? i : indices[i];
    const Item& item = _items[index];
    completed += item.size;

    CMyComPtr<ISequentialOutStream> outStream;
    RINOK(extractCallback->GetStream(index, &outStream, askMode));
    if (!testMode && !outStream)
      continue;

    RINOK(extractCallback->PrepareOperation(askMode));

    Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
    size_t done = 0;
    while (outStream && done < item.size)
    {
      const size_t left = item.size - done;
      const UInt32 want = left > (1u << 20) ? (1u << 20) : static_cast<UInt32>(left);
      UInt32 written = 0;
      const HRESULT hr = outStream->Write(_data.data() + item.offset + done, want, &written);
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

static constexpr const Byte k_Signature[] = { 'A', 's', 'u', 'r', 'a' };

API_FUNC_IsArc IsArc_Asura(const Byte* p, size_t size)
{
  if (size < sizeof(k_Signature))
    return k_IsArc_Res_NEED_MORE;
  if (std::memcmp(p, k_Signature, sizeof(k_Signature)) != 0)
    return k_IsArc_Res_NO;
  return k_IsArc_Res_YES;
}

REGISTER_ARC_I(
  "Asura", "asr pc", 0, 0xAD,
  k_Signature,
  0,
  NArcInfoFlags::kPureStartOpen,
  IsArc_Asura,
  0
)
