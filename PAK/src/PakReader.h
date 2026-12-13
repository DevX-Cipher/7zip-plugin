#pragma once
#include <windows.h>
#include <string.h>
#include <string>
#include <unordered_map>

#include "MyBuffer.h"
#include "MyCom.h"
#include "MyString.h"
#include "MyVector.h"
#include "IArchive.h"
#include "IPassword.h"
#include "StreamUtils.h"
#include "zlib_decoder.h"
#include "zstd.h"
#include "log.h"

namespace NREPak {

  const UInt32 kPakMagic = 0x414B504B;            
  const UInt64 kMaxEntrySize = (UInt64)1 << 31;   
  const UInt64 kMaxDetectSize = (UInt64)1 << 20;  

  enum {
    kFeatNone = 0, kFeatEncrypted = 0x08, kFeatDlc1 = 0x80, kFeatExtra = 0x100,
    kFeatChunked = 0x800, kFeatDlc2 = 0x900
  };
  enum { kStore = 0, kDeflate = 1, kZstd = 2 };

  struct CItem
  {
    UInt64 Hash;
    UInt64 Offset;  
    UInt64 PackSize;
    UInt64 Size;
    UInt64 Attrib;
    Byte Method;
    Byte Encryption;
    bool Chunked;
    UString Path;
  };

  struct CChunk
  {
    UInt64 Offset;
    UInt32 Size;
  };

  inline UInt32 Get32(const Byte* p)
  {
    return (UInt32)p[0] | ((UInt32)p[1] << 8) | ((UInt32)p[2] << 16) | ((UInt32)p[3] << 24);
  }
  inline UInt64 Get64(const Byte* p)
  {
    return Get32(p) | ((UInt64)Get32(p + 4) << 32);
  }

  const int kLimbs = 33;
  const int kWide = kLimbs * 2;

  struct CBig
  {
    UInt32 d[kLimbs];
    CBig() { memset(d, 0, sizeof(d)); }
    void Load(const Byte* src, int len)
    {
      memset(d, 0, sizeof(d));
      for (int i = 0; i < len && i < kLimbs * 4; i++)
        d[i / 4] |= (UInt32)src[i] << ((i % 4) * 8);
    }
    Byte GetByte(int i) const { return (Byte)(d[i / 4] >> ((i % 4) * 8)); }
  };

  inline bool BigLess(const CBig& a, const CBig& b)
  {
    for (int i = kLimbs - 1; i >= 0; i--)
      if (a.d[i] != b.d[i])
        return a.d[i] < b.d[i];
    return false;
  }

  inline void BigSub(CBig& a, const CBig& b)
  {
    UInt64 borrow = 0;
    for (int i = 0; i < kLimbs; i++)
    {
      const UInt64 r = (UInt64)a.d[i] - b.d[i] - borrow;
      a.d[i] = (UInt32)r;
      borrow = r >> 63;
    }
  }

  inline void BigDivMod(const UInt32* num, int numLimbs, const CBig& div, CBig* quot, CBig& rem)
  {
    rem = CBig();
    if (quot)
      *quot = CBig();
    for (int i = numLimbs * 32 - 1; i >= 0; i--)
    {
      UInt32 carry = (num[i / 32] >> (i % 32)) & 1;
      for (int j = 0; j < kLimbs; j++)
      {
        const UInt32 next = rem.d[j] >> 31;
        rem.d[j] = (rem.d[j] << 1) | carry;
        carry = next;
      }
      if (!BigLess(rem, div))
      {
        BigSub(rem, div);
        if (quot && i / 32 < kLimbs)
          quot->d[i / 32] |= (UInt32)1 << (i % 32);
      }
    }
  }

  inline CBig BigMulMod(const CBig& a, const CBig& b, const CBig& m)
  {
    UInt32 t[kWide + 1] = {};
    for (int i = 0; i < kLimbs; i++)
    {
      if (!a.d[i])
        continue;
      UInt64 carry = 0;
      for (int j = 0; j < kLimbs; j++)
      {
        const UInt64 cur = (UInt64)a.d[i] * b.d[j] + t[i + j] + carry;
        t[i + j] = (UInt32)cur;
        carry = cur >> 32;
      }
      t[i + kLimbs] = (UInt32)carry;
    }
    int n = kWide;
    while (n > 1 && !t[n - 1])
      n--;
    CBig rem;
    BigDivMod(t, n, m, NULL, rem);
    return rem;
  }

  inline CBig BigModPow(const CBig& base, const CBig& exp, const CBig& m)
  {
    CBig result;
    result.d[0] = 1;
    CBig b = base;
    int top = kLimbs * 32 - 1;
    while (top >= 0 && !((exp.d[top / 32] >> (top % 32)) & 1))
      top--;
    for (int i = 0; i <= top; i++)
    {
      if ((exp.d[i / 32] >> (i % 32)) & 1)
        result = BigMulMod(result, b, m);
      b = BigMulMod(b, b, m);
    }
    return result;
  }

  static const Byte kTableModulus[129] = {
    0x7D,0x0B,0xF8,0xC1,0x7C,0x23,0xFD,0x3B,0xD4,0x75,0x16,0xD2,0x33,0x21,0xD8,0x10,
    0x71,0xF9,0x7C,0xD1,0x34,0x93,0xBA,0x77,0x26,0xFC,0xAB,0x2C,0xEE,0xDA,0xD9,0x1C,
    0x89,0xE7,0x29,0x7B,0xDD,0x8A,0xAE,0x50,0x39,0xB6,0x01,0x6D,0x21,0x89,0x5D,0xA5,
    0xA1,0x3E,0xA2,0xC0,0x8C,0x93,0x13,0x36,0x65,0xEB,0xE8,0xDF,0x06,0x17,0x67,0x96,
    0x06,0x2B,0xAC,0x23,0xED,0x8C,0xB7,0x8B,0x90,0xAD,0xEA,0x71,0xC4,0x40,0x44,0x9D,
    0x1C,0x7B,0xBA,0xC4,0xB6,0x2D,0xD6,0xD2,0x4B,0x62,0xD6,0x26,0xFC,0x74,0x20,0x07,
    0xEC,0xE3,0x59,0x9A,0xE6,0xAF,0xB9,0xA8,0x35,0x8B,0xE0,0xE8,0xD3,0xCD,0x45,0x65,
    0xB0,0x91,0xC4,0x95,0x1B,0xF3,0x23,0x1E,0xC6,0x71,0xCF,0x3E,0x35,0x2D,0x6B,0xE3,
    0x00 };
  static const Byte kTableExponent[4] = { 0x01,0x00,0x01,0x00 };

  static const Byte kResModulus[33] = {
    0x13,0xD7,0x9C,0x89,0x88,0x91,0x48,0x10,0xD7,0xAA,0x78,0xAE,0xF8,0x59,0xDF,0x7D,
    0x3C,0x43,0xA0,0xD0,0xBB,0x36,0x77,0xB5,0xF0,0x5C,0x02,0xAF,0x65,0xD8,0x77,0x03,
    0x00 };
  static const Byte kResExponent[33] = {
    0xC0,0xC2,0x77,0x1F,0x5B,0x34,0x6A,0x01,0xC7,0xD4,0xD7,0x85,0x2E,0x42,0x2B,0x3B,
    0x16,0x3A,0x17,0x13,0x16,0xEA,0x83,0x30,0x30,0xDF,0x3F,0xF4,0x25,0x93,0x20,0x01,
    0x00 };

  inline void DecryptTable(Byte* data, size_t size, const Byte* encKey)
  {
    CBig key, mod, exp;
    key.Load(encKey, 128);
    mod.Load(kTableModulus, sizeof(kTableModulus));
    exp.Load(kTableExponent, sizeof(kTableExponent));
    const CBig res = BigModPow(key, exp, mod);

    Byte k[128];
    for (int i = 0; i < 128; i++)
      k[i] = res.GetByte(i);
    int len = 128;
    while (len > 1 && !k[len - 1])
      len--;
    if (len < 32)
    {
      logDebug(L"DecryptTable: derived key too short (%d bytes), table left encrypted", len);
      return;
    }
    for (size_t i = 0; i < size; i++)
      data[i] ^= (Byte)(i + k[i % 32] * k[i % 29]);
  }

  inline bool DecryptResource(const Byte* src, size_t srcSize, CByteBuffer& out)
  {
    if (srcSize < 8)
      return false;
    UInt64 plain = 0;
    for (int i = 0; i < 8; i++)
      plain |= (UInt64)src[i] << (i * 8);
    const size_t blocks = (srcSize - 8) / 128;
    if (plain > (UInt64)blocks * 8)
      return false;

    out.Alloc((size_t)plain);
    CBig mod, exp;
    mod.Load(kResModulus, sizeof(kResModulus));
    exp.Load(kResExponent, sizeof(kResExponent));

    size_t pos = 0;
    for (size_t i = 0; i < blocks && pos < (size_t)plain; i++, pos += 8)
    {
      const Byte* p = src + 8 + i * 128;
      CBig key, data, quot, rem;
      key.Load(p, 64);
      data.Load(p + 64, 64);
      const CBig divisor = BigModPow(key, exp, mod);
      bool zero = true;
      for (int j = 0; j < kLimbs; j++)
        if (divisor.d[j])
          zero = false;
      if (zero)
        return false;
      BigDivMod(data.d, kLimbs, divisor, &quot, rem);
      for (size_t b = 0; b < 8 && pos + b < (size_t)plain; b++)
        ((Byte*)out)[pos + b] = quot.GetByte((int)b);
    }
    return true;
  }

  struct CMagic { UInt32 Magic; const char* Ext; };

  static const CMagic kMagic0[] = {
    { 0x000001D8,"motlist" },{ 0x00424454,"tdb" },{ 0x00424956,"vib" },{ 0x00444957,"wid" },
    { 0x00444F4C,"lod" },{ 0x00444252,"rbd" },{ 0x004C4452,"rdl" },{ 0x00424650,"pfb" },
    { 0x00464453,"mmtr" },{ 0x0046444D,"mdf2" },{ 0x004C4F46,"fol" },{ 0x004E4353,"scn" },
    { 0x004F4C43,"clo" },{ 0x00504D4C,"lmp" },{ 0x00535353,"sss" },{ 0x00534549,"ies" },
    { 0x00530040,"wel" },{ 0x00584554,"tex" },{ 0x00525355,"user" },{ 0x005A5352,"wcc" },
    { 0x004C4750,"pgl" },{ 0x00474C44,"dlg" },{ 0x00474F50,"pog" },{ 0x004C4D47,"gml" },
    { 0x00535453,"sts" },{ 0x04034B50,"zip" },{ 0x414B504B,"pak" },{ 0x494C5356,"vsli" },
    { 0x444F4C53,"slod" },{ 0x424F4345,"ecob" },{ 0x50524C43,"clrp" },{ 0x484C4946,"filh" },
    { 0x4156495A,"ziva" },{ 0x52415453,"star" },{ 0x49484556,"vehi" },{ 0x444E5247,"grnd" },
    { 0x20204648,"hf" },{ 0x0A4C5447,"gtl" },{ 0x4B424343,"ccbk" },{ 0x20464843,"chf" },
    { 0x4854444D,"mdth" },{ 0x5443504D,"mpct" },{ 0x594C504D,"mply" },{ 0x50415257,"wrap" },
    { 0x50534C43,"clsp" },{ 0x4F49434F,"ocio" },{ 0x4F434F43,"coco" },{ 0x5F525350,"psr_bvhl" },
    { 0x4403FBF5,"ncf" },{ 0x5DD45FC6,"ncf" },{ 0x444D5921,"ymd" },{ 0x52544350,"pctr" },
    { 0x44474C4D,"mlgd" },{ 0x20434452,"rdc" },{ 0x50464E4E,"nnfp" },{ 0x4D534C43,"clsm" },
    { 0x54414D2E,"mat" },{ 0x54464453,"sdft" },{ 0x44424453,"sdbd" },{ 0x52554653,"sfur" },
    { 0x464E4946,"finf" },{ 0x4D455241,"arem" },{ 0x21545353,"sst" },{ 0x204D4252,"rbm" },
    { 0x4D534648,"hfsm" },{ 0x59444F42,"rdd" },{ 0x20464544,"def" },{ 0x4252504E,"nprb" },
    { 0x44484B42,"bnk" },{ 0x75B22630,"mov" },{ 0x4853454D,"mesh" },{ 0x4B504B41,"pck" },
    { 0x50534552,"spmdl" },{ 0x54564842,"fsmv2" },{ 0x4C4F4352,"rcol" },{ 0x5556532E,"uvs" },
    { 0x4C494643,"cfil" },{ 0x54504E47,"gnpt" },{ 0x54414D43,"cmat" },{ 0x44545254,"trtd" },
    { 0x50494C43,"clip" },{ 0x564D4552,"mov" },{ 0x414D4941,"aimapattr" },{ 0x504D4941,"aimp" },
    { 0x72786665,"efx" },{ 0x736C6375,"ucls" },{ 0x54435846,"fxct" },{ 0x58455452,"rtex" },
    { 0x37863546,"oft" },{ 0x4F464246,"oft" },{ 0x4C4F434D,"mcol" },{ 0x46454443,"cdef" },
    { 0x504F5350,"psop" },{ 0x454D414D,"mame" },{ 0x43414D4D,"mameac" },{ 0x544C5346,"fslt" },
    { 0x64637273,"srcd" },{ 0x68637273,"asrc" },{ 0x4F525541,"auto" },{ 0x7261666C,"lfar" },
    { 0x52524554,"terr" },{ 0x736E636A,"jcns" },{ 0x6C626C74,"tmlbld" },{ 0x54455343,"cset" },
    { 0x726D6565,"eemr" },{ 0x434C4244,"dblc" },{ 0x384D5453,"stmesh" },{ 0x32736674,"tmlfsm2" },
    { 0x45555141,"aque" },{ 0x46554247,"gbuf" },{ 0x4F4C4347,"gclo" },{ 0x44525453,"srtd" },
    { 0x544C4946,"filt" },
  };

  static const CMagic kMagic4[] = {
    { 0x00766544,"dev" },{ 0x6778656A,"jexg" },{ 0x4C474C44,"dlgl" },{ 0x86354600,"oft" },
    { 0x6C6D6B69,"ikml" },{ 0x326E6863,"chn2" },{ 0x6B696266,"fbik" },{ 0x74646566,"fedt" },
    { 0x73627472,"rtbs" },{ 0x67727472,"rtrg" },{ 0x67636B69,"ikcg" },{ 0x45445046,"fpde" },
    { 0x64776863,"chwd" },{ 0x6E616863,"chain" },{ 0x6E6C6B73,"fbxskel" },{ 0x47534D47,"msg" },
    { 0x52495547,"gui" },{ 0x47464347,"gcfg" },{ 0x72617675,"uvar" },{ 0x544E4649,"ifnt" },
    { 0x20746F6D,"mot" },{ 0x70797466,"mov" },{ 0x6D61636D,"mcam" },{ 0x6572746D,"mtre" },
    { 0x6D73666D,"mfsm" },{ 0x74736C6D,"motlist" },{ 0x6B6E626D,"motbank" },{ 0x3273666D,"motfsm2" },
    { 0x74736C63,"mcamlist" },{ 0x70616D6A,"jmap" },{ 0x736E636A,"jcns" },{ 0x4E414554,"tean" },
    { 0x61646B69,"ikda" },{ 0x736C6B69,"ikls" },{ 0x72746B69,"iktr" },{ 0x326C6B69,"ikl2" },
    { 0x72686366,"fchr" },{ 0x544C5346,"fslt" },{ 0x6B6E6263,"cbnk" },{ 0x30474154,"havokcl" },
    { 0x52504347,"gcpr" },{ 0x74646366,"fcmndatals" },{ 0x67646C6A,"jointlodgroup" },{ 0x444E5347,"gsnd" },
    { 0x59545347,"gsty" },{ 0x3267656C,"leg2" },
  };

  inline const char* DetectByMagic(const Byte* p, size_t size)
  {
    if (size >= 4)
      for (const CMagic& m : kMagic0)
        if (m.Magic == Get32(p))
          return m.Ext;
    if (size >= 8)
      for (const CMagic& m : kMagic4)
        if (m.Magic == Get32(p + 4))
          return m.Ext;
    return NULL;
  }

  inline UInt32 HashName(const std::string& s)
  {
    UInt32 h = 0xFFFFFFFF;
    const size_t len = s.size();
    for (size_t i = 0; i < len; i += 2)
    {
      UInt32 k = (Byte)s[i];
      const bool pair = (i + 1 < len);
      if (pair)
        k |= (UInt32)(Byte)s[i + 1] << 16;
      k *= 0xcc9e2d51;
      k = (k << 15) | (k >> 17);
      k *= 0x1b873593;
      h ^= k;
      if (pair)
      {
        h = (h << 13) | (h >> 19);
        h = h * 5 + 0xe6546b64;
      }
    }
    h ^= (UInt32)(len * 2);
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    h ^= h >> 16;
    return h;
  }

  typedef std::unordered_map<UInt64, std::string> CNameMap;

  inline void AddName(CNameMap& names, const std::string& line)
  {
    if (line.empty())
      return;
    std::string lower = line, upper = line;
    for (size_t i = 0; i < line.size(); i++)
    {
      const char c = line[i];
      if (c >= 'A' && c <= 'Z') lower[i] = (char)(c + 32);
      if (c >= 'a' && c <= 'z') upper[i] = (char)(c - 32);
    }
    names.emplace(((UInt64)HashName(upper) << 32) | HashName(lower), line);
  }

  inline void LoadNames(CNameMap& names)
  {
    HMODULE module = NULL;
    if (!GetModuleHandleExW(
      GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
      (LPCWSTR)&kMaxEntrySize, &module))
    {
      logDebug(L"LoadNames: GetModuleHandleExW failed, err=%lu", GetLastError());
      return;
    }
    wchar_t path[MAX_PATH];
    const DWORD len = GetModuleFileNameW(module, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH)
    {
      logDebug(L"LoadNames: GetModuleFileNameW failed, len=%lu err=%lu", len, GetLastError());
      return;
    }
    std::wstring list(path, len);
    list.resize(list.find_last_of(L'\\') + 1);
    list += L"PAK.list";

    HANDLE file = CreateFileW(list.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
    {
      logDebug(L"LoadNames: cannot open %s, err=%lu (names will be hashes only)", list.c_str(), GetLastError());
      return;
    }
    std::string line;
    char buf[1 << 16];
    DWORD got = 0;
    while (ReadFile(file, buf, sizeof(buf), &got, NULL) && got != 0)
      for (DWORD i = 0; i < got; i++)
      {
        if (buf[i] != '\n' && buf[i] != '\r')
          line += buf[i];
        else
        {
          AddName(names, line);
          line.clear();
        }
      }
    AddName(names, line);
    CloseHandle(file);
    logDebug(L"LoadNames: loaded %llu names from %s", (unsigned long long)names.size(), list.c_str());
  }

  inline UString ToPath(const std::string& s)
  {
    std::wstring w;
    const int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (len > 0)
    {
      w.resize(len);
      MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    }
    for (wchar_t& c : w)
      if (c == L'/')
        c = L'\\';
    return UString(w.c_str());
  }

  inline bool LooksLikeZstd(const Byte* p, size_t size)
  {
    return size >= 4 && Get32(p) == 0xFD2FB528;
  }

  inline bool ZstdUnpack(const Byte* src, size_t srcSize, Byte* dst, size_t dstCap, size_t& written)
  {
    written = 0;
    Byte dummy = 0;
    if (!dst)
      dst = &dummy;  
    size_t got = 0;
    const ZstdResult r = ZstdDecode(src, srcSize, dst, dstCap, &got);
    if (r != ZSTD_OK)
    {
      logDebug(L"ZstdUnpack: ZstdDecode error=%d srcSize=%llu cap=%llu", (int)r,
        (unsigned long long)srcSize, (unsigned long long)dstCap);
      return false;
    }
    written = got;
    return true;
  }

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

  inline bool InflateRaw(const Byte* src, size_t srcSize, Byte* dst, size_t dstSize)
  {
    ByteVector* bv = bytevector_create(dstSize < 256 ? 256 : dstSize);
    if (!bv)
    {
      logDebug(L"InflateRaw: out of memory (size=%llu)", (unsigned long long)dstSize);
      return false;
    }
    size_t consumed = 0;
    const int rc = zlib_decompress_deflate(src, srcSize, bv, &consumed);
    bool ok = false;
    if (rc != 0)
      logDebug(L"InflateRaw: inflate failed rc=%d srcSize=%llu produced=%llu",
        rc, (unsigned long long)srcSize, (unsigned long long)bv->length);
    else if (bv->length != dstSize)
      logDebug(L"InflateRaw: size mismatch, produced=%llu expected=%llu",
        (unsigned long long)bv->length, (unsigned long long)dstSize);
    else
      ok = true;
    if (ok && dstSize)
      memcpy(dst, bv->data, dstSize);
    bytevector_free(bv);
    return ok;
  }

  inline void LogItemFail(const wchar_t* what, const CItem& it)
  {
    logDebug(L"Decode fail: %s | hash=%016llX method=%u enc=%u chunked=%d off=%llu pack=%llu size=%llu attrib=0x%llX path=%s",
      what, (unsigned long long)it.Hash, (unsigned)it.Method, (unsigned)it.Encryption, (int)it.Chunked,
      (unsigned long long)it.Offset, (unsigned long long)it.PackSize, (unsigned long long)it.Size,
      (unsigned long long)it.Attrib, (const wchar_t*)it.Path);
  }

  class CReader
  {
  public:
    CObjectVector<CItem> Items;
    UInt64 FileSize = 0;
    UInt64 HeadersSize = 0;

    void Clear()
    {
      Items.Clear();
      _chunks.Clear();
      _stream.Release();
      FileSize = HeadersSize = 0;
      _maxBlock = 0;
    }

    HRESULT Open(IInStream* stream)
    {
      Clear();
      _stream = stream;
      RINOK(stream->Seek(0, STREAM_SEEK_END, &FileSize));
      RINOK(stream->Seek(0, STREAM_SEEK_SET, NULL));

      Byte h[16];
      RINOK(Read(h, sizeof(h)));
      unsigned major = h[4], minor = h[5];
      unsigned feat = h[6] | (h[7] << 8);

      if (Get32(h) == 0 && Get32(h + 4) == 0 && Get32(h + 8) != 0)
      {
        logDebug(L"Open: magic/version/feature zeroed, attempting header recovery");
        if (!RecoverHeader(Get32(h + 8), major, minor, feat))
        {
          logDebug(L"Open: header recovery failed first16=%08X %08X %08X %08X fileSize=%llu",
            Get32(h), Get32(h + 4), Get32(h + 8), Get32(h + 12), (unsigned long long)FileSize);
          LogBytes(L"Head", 0, 128);
          if (FileSize > 128)
            LogBytes(L"Tail", FileSize - 64, 64);
          LogUnrealFooter();
          return S_FALSE;
        }
        RINOK(_stream->Seek(16, STREAM_SEEK_SET, NULL));
      }
      else
      {
        const bool v2c = (major == 2 && minor == 0);
        if (Get32(h) != kPakMagic || (!v2c && !(major == 4 && minor <= 2)))
        {
          logDebug(L"Open: rejected, magic=%08X version=%u.%u first16=%08X %08X %08X %08X",
            Get32(h), major, minor, Get32(h), Get32(h + 4), Get32(h + 8), Get32(h + 12));
          LogUnrealFooter();
          return S_FALSE;
        }
      }
      const bool v2 = (major == 2 && minor == 0);

      if (feat != kFeatNone && feat != kFeatEncrypted && feat != kFeatDlc1
        && feat != kFeatExtra && feat != kFeatChunked && feat != kFeatDlc2)
      {
        logDebug(L"Open: unsupported feature flags 0x%X (version %u.%u)", feat, major, minor);
        return S_FALSE;
      }

      const UInt32 numFiles = Get32(h + 8);
      const unsigned entrySize = v2 ? 24 : 48;
      logDebug(L"Open: version=%u.%u feat=0x%X files=%u entrySize=%u fileSize=%llu",
        major, minor, feat, (unsigned)numFiles, entrySize, (unsigned long long)FileSize);
      if ((UInt64)numFiles * entrySize > FileSize)
      {
        logDebug(L"Open: entry table (%llu bytes) larger than the file", (unsigned long long)numFiles * entrySize);
        return S_FALSE;
      }

      const size_t tableSize = (size_t)numFiles * entrySize;
      CByteBuffer table(tableSize);
      RINOK(Read(table, tableSize));

      const bool chunkedPak = (feat == kFeatChunked || feat == kFeatDlc2);
      if (feat != kFeatNone)
      {
        const int skip = (feat == kFeatExtra) ? 4 : (feat == kFeatDlc1 || feat == kFeatDlc2) ? 9 : 0;
        logDebug(L"Open: encrypted table, skip=%d chunkedPak=%d", skip, (int)chunkedPak);
        RINOK(_stream->Seek(skip, STREAM_SEEK_CUR, NULL));
        Byte key[128];
        RINOK(Read(key, sizeof(key)));
        DecryptTable(table, tableSize, key);
        if (chunkedPak)
        {
          RINOK(ReadChunkMap());
        }
      }
      RINOK(_stream->Seek(0, STREAM_SEEK_CUR, &HeadersSize));

      CNameMap names;
      LoadNames(names);

      UInt32 numNamed = 0, numUnknown = 0, numStore = 0, numDeflate = 0, numZstd = 0;
      UInt32 numChunked = 0, numOther = 0, numEnc = 0;

      const Byte* p = table;
      for (UInt32 i = 0; i < numFiles; i++, p += entrySize)
      {
        CItem item;
        if (v2) 
        {
          item.Offset = Get64(p);
          item.Size = item.PackSize = Get64(p + 8);
          item.Hash = Get64(p + 16);
          item.Attrib = 0;
        }
        else    
        {
          item.Hash = Get64(p);
          item.Offset = Get64(p + 8);
          item.PackSize = Get64(p + 16);
          item.Size = Get64(p + 24);
          item.Attrib = Get64(p + 32);
        }
        item.Method = (Byte)(item.Attrib & 0xF);
        item.Encryption = (Byte)(item.Attrib >> 16);
        item.Chunked = chunkedPak && item.Method == kStore
          && (item.Attrib == 0x1000000 || item.Attrib == 0x1000400);

        if (item.Chunked) numChunked++;
        else if (item.Method == kStore) numStore++;
        else if (item.Method == kDeflate) numDeflate++;
        else if (item.Method == kZstd) numZstd++;
        else
        {
          if (numOther < 5)
            logDebug(L"Open: entry %u has unsupported method %u attrib=0x%llX hash=%016llX",
              (unsigned)i, (unsigned)item.Method, (unsigned long long)item.Attrib, (unsigned long long)item.Hash);
          numOther++;
        }
        if (item.Encryption) numEnc++;

        const CNameMap::const_iterator it = names.find(item.Hash);
        if (it != names.end())
        {
          item.Path = ToPath(it->second);
          numNamed++;
        }
        else
        {
          numUnknown++;
          char name[32] = "__Unknown/";
          for (int k = 0; k < 16; k++)
            name[10 + k] = "0123456789ABCDEF"[(item.Hash >> (60 - 4 * k)) & 0xF];
          name[26] = 0;
          item.Path = ToPath(name);
          const char* ext = Detect(item);
          if (ext)
          {
            item.Path += L'.';
            item.Path += ToPath(ext);
          }
        }
        Items.Add(item);
      }
      logDebug(L"Open: done items=%u named=%u unknown=%u store=%u deflate=%u zstd=%u chunked=%u other=%u encrypted=%u headers=%llu",
        (unsigned)Items.Size(), numNamed, numUnknown, numStore, numDeflate, numZstd, numChunked, numOther, numEnc,
        (unsigned long long)HeadersSize);
      return S_OK;
    }

    HRESULT Decode(const CItem& item, CByteBuffer& out)
    {
      if (item.PackSize > kMaxEntrySize || item.Size > kMaxEntrySize)
      {
        LogItemFail(L"entry larger than kMaxEntrySize", item);
        return E_NOTIMPL;
      }
      if (item.Chunked)
        return DecodeChunked(item, out);
      if (item.Offset > FileSize || item.PackSize > FileSize - item.Offset)
      {
        LogItemFail(L"data range lies outside the file", item);
        return S_FALSE;
      }
      if (item.Method > kZstd)
      {
        LogItemFail(L"unsupported compression method", item);
        return E_NOTIMPL;
      }

      RINOK(_stream->Seek((Int64)item.Offset, STREAM_SEEK_SET, NULL));
      size_t srcSize = (size_t)item.PackSize;
      CByteBuffer src(srcSize);
      RINOK(Read(src, srcSize));

      if (item.Method == kStore)
      {
        out = src;
        return S_OK;
      }

      if (item.Encryption == 1)
      {
        CByteBuffer plain;
        if (!DecryptResource(src, srcSize, plain))
        {
          LogItemFail(L"DecryptResource failed", item);
          return S_FALSE;
        }
        src = plain;
        srcSize = src.Size();
      }

      out.Alloc((size_t)item.Size);
      if (item.Method == kDeflate)
      {
        if (!InflateRaw(src, srcSize, out, out.Size()))
        {
          LogItemFail(L"InflateRaw failed", item);
          return S_FALSE;
        }
        return S_OK;
      }

      size_t written = 0;
      if (!ZstdUnpack(src, srcSize, out, out.Size(), written) || written != out.Size())
      {
        LogItemFail(L"ZstdUnpack failed or size mismatch", item);
        return S_FALSE;
      }
      return S_OK;
    }

  private:
    CMyComPtr<IInStream> _stream;
    CRecordVector<CChunk> _chunks;
    UInt32 _maxBlock = 0;

    UInt32 TableBad(const Byte* t, UInt32 n, bool v2) const
    {
      const unsigned es = v2 ? 24 : 48;
      UInt32 bad = 0;
      for (UInt32 i = 0; i < n; i++, t += es)
      {
        UInt64 off, pack;
        bool badEntry = false;
        if (v2)
        {
          off = Get64(t);
          pack = Get64(t + 8);
        }
        else
        {
          off = Get64(t + 8);
          pack = Get64(t + 16);
          if ((t[32] & 0xF) > kZstd)
            badEntry = true;
        }
        if (off > FileSize || pack > FileSize - off)
          badEntry = true;
        if (badEntry)
          bad++;
      }
      return bad;
    }

    bool TablePlausible(const Byte* t, UInt32 n, bool v2) const
    {
      return n != 0 && (UInt64)TableBad(t, n, v2) * 10 <= n;
    }

    void LogBytes(const wchar_t* tag, UInt64 off, size_t n)
    {
      if (off >= FileSize)
        return;
      if (n > FileSize - off)
        n = (size_t)(FileSize - off);
      CByteBuffer b(n);
      if (_stream->Seek((Int64)off, STREAM_SEEK_SET, NULL) != S_OK || Read(b, n) != S_OK)
        return;
      const Byte* p = b;
      for (size_t i = 0; i < n; i += 16)
      {
        wchar_t line[16 * 3 + 1];
        size_t k = 0;
        for (size_t j = 0; j < 16 && i + j < n; j++)
        {
          line[k++] = L"0123456789ABCDEF"[p[i + j] >> 4];
          line[k++] = L"0123456789ABCDEF"[p[i + j] & 15];
          line[k++] = L' ';
        }
        line[k] = 0;
        logDebug(L"%s +%llX: %s", tag, (unsigned long long)(off + i), line);
      }
    }

    bool RecoverHeader(UInt32 numFiles, unsigned& major, unsigned& minor, unsigned& feat)
    {
      static const unsigned feats[] = {
        kFeatNone, kFeatEncrypted, kFeatDlc1, kFeatExtra, kFeatChunked, kFeatDlc2 };

      for (int ver = 0; ver < 2; ver++)
      {
        const bool v2 = (ver == 1);  
        const UInt64 ts64 = (UInt64)numFiles * (v2 ? 24 : 48);
        if (16 + ts64 > FileSize)
        {
          logDebug(L"Recover: layout=%s skipped, table (%llu bytes) does not fit in file (%llu bytes)",
            v2 ? L"v2.0(24B)" : L"v4.x(48B)", (unsigned long long)ts64, (unsigned long long)FileSize);
          continue;
        }
        const size_t ts = (size_t)ts64;

        CByteBuffer raw(ts);
        if (_stream->Seek(16, STREAM_SEEK_SET, NULL) != S_OK || Read(raw, ts) != S_OK)
          continue;

        for (unsigned f : feats)
        {
          CByteBuffer work = raw;
          if (f != kFeatNone)
          {
            const int skip = (f == kFeatExtra) ? 4 : (f == kFeatDlc1 || f == kFeatDlc2) ? 9 : 0;
            Byte key[128];
            if (16 + ts64 + skip + 128 > FileSize
              || _stream->Seek((Int64)(16 + ts64 + skip), STREAM_SEEK_SET, NULL) != S_OK
              || Read(key, sizeof(key)) != S_OK)
              continue;
            DecryptTable(work, ts, key);
          }
          const UInt32 badCount = TableBad(work, numFiles, v2);
          logDebug(L"Recover: layout=%s feat=0x%X bad=%u of %u entries",
            v2 ? L"v2.0(24B)" : L"v4.x(48B)", f, (unsigned)badCount, (unsigned)numFiles);
          if (TablePlausible(work, numFiles, v2))
          {
            major = v2 ? 2 : 4;
            minor = v2 ? 0 : 2;
            feat = f;
            logDebug(L"Open: header recovered -> version=%u.%u feat=0x%X", major, minor, f);
            return true;
          }
        }
      }
      return false;
    }

    void LogUnrealFooter()
    {
      const size_t n = (size_t)(FileSize < 512 ? FileSize : 512);
      if (n < 44)
        return;
      CByteBuffer tail(n);
      if (_stream->Seek((Int64)(FileSize - n), STREAM_SEEK_SET, NULL) != S_OK || Read(tail, n) != S_OK)
        return;
      const Byte* t = tail;
      for (size_t i = 0; i + 24 <= n; i++)
        if (Get32(t + i) == 0x5A6F12E1)
        {
          logDebug(L"Open: Unreal Engine pak footer found %llu bytes from end: version=%u indexOffset=%llu indexSize=%llu",
            (unsigned long long)(n - i), (unsigned)Get32(t + i + 4),
            (unsigned long long)Get64(t + i + 8), (unsigned long long)Get64(t + i + 16));
          return;
        }
      logDebug(L"Open: no Unreal Engine pak footer in the last %llu bytes", (unsigned long long)n);
    }

    HRESULT Read(void* data, size_t size)
    {
      return ReadStream_FALSE(_stream, data, size);
    }

    const char* Detect(const CItem& item)
    {
      if (item.Chunked)  
      {
        if (item.Offset >= (UInt64)_chunks.Size())
          return NULL;
        const CChunk c = _chunks[(unsigned)item.Offset];
        if (c.Size == 0 || c.Offset > FileSize || c.Size > FileSize - c.Offset)
          return NULL;
        CByteBuffer src(c.Size);
        if (_stream->Seek((Int64)c.Offset, STREAM_SEEK_SET, NULL) != S_OK || Read(src, c.Size) != S_OK)
          return NULL;
        if (!LooksLikeZstd(src, c.Size))
          return DetectByMagic(src, c.Size);
        CByteBuffer block(_maxBlock);
        size_t n = 0;
        if (!ZstdUnpack(src, c.Size, block, block.Size(), n))
          return NULL;
        return DetectByMagic(block, n);
      }
      if (item.Method == kStore)
      {
        Byte head[8];
        if (item.Size < sizeof(head) || item.Offset > FileSize
          || _stream->Seek((Int64)item.Offset, STREAM_SEEK_SET, NULL) != S_OK
          || Read(head, sizeof(head)) != S_OK)
          return NULL;
        return DetectByMagic(head, sizeof(head));
      }
      if (item.Size > kMaxDetectSize)
        return NULL;
      CByteBuffer data;
      if (Decode(item, data) != S_OK)
        return NULL;
      return DetectByMagic(data, data.Size());
    }

    HRESULT ReadChunkMap()
    {
      Byte head[8];
      RINOK(Read(head, sizeof(head)));
      _maxBlock = Get32(head);
      const UInt32 count = Get32(head + 4);
      logDebug(L"ReadChunkMap: maxBlock=%u chunks=%u", (unsigned)_maxBlock, (unsigned)count);
      if (_maxBlock == 0 || _maxBlock > (1 << 26) || (UInt64)count * 8 > FileSize)
      {
        logDebug(L"ReadChunkMap: invalid chunk map header");
        return S_FALSE;
      }

      CByteBuffer map((size_t)count * 8);
      RINOK(Read(map, (size_t)count * 8));

      UInt64 high = 0;
      UInt32 prev = 0;
      for (UInt32 i = 0; i < count; i++)
      {
        const Byte* p = (const Byte*)map + (size_t)i * 8;
        const UInt32 offset = Get32(p);
        if (offset < prev)
          high += (UInt64)1 << 32;
        prev = offset;
        CChunk c;
        c.Offset = high | offset;
        c.Size = Get32(p + 4) >> 10;
        _chunks.Add(c);
      }
      return S_OK;
    }

    HRESULT DecodeChunked(const CItem& item, CByteBuffer& out)
    {
      const size_t size = (size_t)item.Size;
      out.Alloc(size);
      if (size)
        memset(out, 0, size);

      CByteBuffer block(_maxBlock);
      UInt64 id = item.Offset;
      UInt64 done = 0;
      size_t pos = 0;

      while (done < item.PackSize)
      {
        if (id >= (UInt64)_chunks.Size())
        {
          LogItemFail(L"chunk index out of range", item);
          return S_FALSE;
        }
        const CChunk c = _chunks[(unsigned)id++];
        if (c.Size == 0 || c.Size > FileSize)
        {
          logDebug(L"DecodeChunked: bad chunk %llu size=%u", (unsigned long long)(id - 1), (unsigned)c.Size);
          LogItemFail(L"invalid chunk size", item);
          return S_FALSE;
        }

        CByteBuffer src(c.Size);
        RINOK(_stream->Seek((Int64)c.Offset, STREAM_SEEK_SET, NULL));
        RINOK(Read(src, c.Size));
        done += c.Size;

        const Byte* data = src;
        size_t dataSize = c.Size;

        if (LooksLikeZstd(src, c.Size))
        {
          size_t n = 0;
          if (!ZstdUnpack(src, c.Size, block, block.Size(), n))
          {
            LogItemFail(L"chunk zstd failed", item);
            return S_FALSE;
          }
          data = block;
          dataSize = n;
        }

        const size_t copy = (dataSize < size - pos) ? dataSize : size - pos;
        if (copy)
          memcpy((Byte*)out + pos, data, copy);
        pos += copy;
      }
      if (pos != size)
        logDebug(L"DecodeChunked: filled %llu of %llu bytes", (unsigned long long)pos, (unsigned long long)size);
      return S_OK;
    }
  };

}