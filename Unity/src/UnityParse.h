#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <algorithm>
#include <functional>
#include <string>
#include <vector>

#include "Alloc.h"     
#include "UnityTexture.h"
#include "UnityMesh.h"
#include "UnityGameObject.h"
#include "UnityInfo.h"
#include "LzmaDec.h"

namespace NUnity {

  const uint64_t kMaxSize = (uint64_t)1 << 31;
  typedef std::function<bool(uint64_t off, void* data, size_t size)> ReadFunc;

  struct CCursor
  {
    const uint8_t* p;
    size_t size, pos = 0;
    bool big = true, ok = true;
    CCursor(const uint8_t* data, size_t n) : p(data), size(n) {}

    const uint8_t* Take(uint64_t n)
    {
      if (!ok || n > size - pos) { ok = false; return NULL; }
      const uint8_t* r = p + pos;
      pos += (size_t)n;
      return r;
    }
    uint64_t Int(unsigned n)
    {
      const uint8_t* b = Take(n);
      uint64_t v = 0;
      if (b)
        for (unsigned i = 0; i < n; i++)
          v |= (uint64_t)b[big ? n - 1 - i : i] << (8 * i);
      return v;
    }
    uint8_t U8() { return (uint8_t)Int(1); }
    uint16_t U16() { return (uint16_t)Int(2); }
    uint32_t U32() { return (uint32_t)Int(4); }
    uint64_t U64() { return Int(8); }
    void Align(size_t a) { const size_t r = pos % a; if (r) Take(a - r); }
    std::string CStr()
    {
      std::string s;
      for (;;)
      {
        const uint8_t c = U8();
        if (!ok || !c) return s;
        s += (char)c;
      }
    }
  };

  inline bool Lz4Decode(const uint8_t* src, size_t srcSize, uint8_t* dst, size_t dstSize)
  {
    size_t s = 0, d = 0;
    auto length = [&](size_t& len) -> bool {
      if (len != 15) return true;
      uint8_t b;
      do
      {
        if (s >= srcSize) return false;
        b = src[s++];
        len += b;
      } while (b == 255);
      return true;
      };
    while (s < srcSize)
    {
      const unsigned token = src[s++];
      size_t lit = token >> 4;
      if (!length(lit) || lit > srcSize - s || lit > dstSize - d) return false;
      if (lit) memcpy(dst + d, src + s, lit);
      s += lit;
      d += lit;
      if (s == srcSize) break;
      if (srcSize - s < 2) return false;
      const size_t back = src[s] | ((size_t)src[s + 1] << 8);
      s += 2;
      size_t len = token & 15;
      if (!length(len)) return false;
      len += 4;
      if (!back || back > d || len > dstSize - d) return false;
      for (; len; len--, d++)
        dst[d] = dst[d - back];
    }
    return d == dstSize;
  }

  inline bool Unpack(unsigned method, const uint8_t* src, size_t srcSize, uint8_t* dst, size_t dstSize)
  {
    if (method == 0)
    {
      if (srcSize != dstSize) return false;
      if (dstSize) memcpy(dst, src, dstSize);
      return true;
    }
    if (method == 2 || method == 3)
      return Lz4Decode(src, srcSize, dst, dstSize);
    if (method == 1)
    {
      if (srcSize < LZMA_PROPS_SIZE) return false;
      SizeT out = dstSize, in = srcSize - LZMA_PROPS_SIZE;
      ELzmaStatus status;
      return LzmaDecode(dst, &out, src + LZMA_PROPS_SIZE, &in, src, LZMA_PROPS_SIZE,
        LZMA_FINISH_ANY, &status, &g_Alloc) == SZ_OK && out == dstSize;
    }
    return false;
  }

  struct CEntry
  {
    std::string path;
    uint64_t offset = 0;
    uint64_t size = 0;
    bool textAsset = false;
    bool isTexture = false;
    CTexture tex;
    bool isMesh = false;
    CMesh mesh;
    std::string source;
    uint64_t srcOffset = 0, srcSize = 0;
    int classId = 0;          
    int64_t pathId = 0;
    std::string type;          
    std::string text;         
    bool isText = false;
  };

  struct CBlock
  {
    uint64_t packOff, off;
    uint32_t packSize, size;
    unsigned method;
  };

  inline bool ParseBundle(const ReadFunc& read, uint64_t fileSize,
    std::vector<CBlock>& blocks, std::vector<CEntry>& entries)
  {
    std::vector<uint8_t> head((size_t)std::min<uint64_t>(fileSize, 512));
    if (head.empty() || !read(0, head.data(), head.size())) return false;
    CCursor c(head.data(), head.size());
    if (c.CStr() != "UnityFS") return false;
    const uint32_t version = c.U32();
    c.CStr();
    const std::string revision = c.CStr();
    const uint64_t bundleSize = c.U64();
    const uint32_t packSize = c.U32(), size = c.U32(), flags = c.U32();
    if (!c.ok || bundleSize > fileSize || packSize > bundleSize || size > (1u << 28))
      return false;

    if (version >= 7)
      c.Align(16);
    else if (revision.compare(0, 6, "2019.4") == 0)
    {
      const size_t end = (c.pos + 15) & ~(size_t)15;
      size_t i = c.pos;
      while (i < end && i < head.size() && !head[i]) i++;
      if (i == end) c.pos = end;
    }

    const bool atEnd = (flags & 0x80) != 0;
    const uint64_t infoOff = atEnd ? bundleSize - packSize : c.pos;
    uint64_t dataOff = atEnd ? c.pos : c.pos + (uint64_t)packSize;
    if (flags & 0x200)
      dataOff = (dataOff + 15) & ~(uint64_t)15;

    std::vector<uint8_t> pack(packSize), info(size);
    if (!packSize || !size || !read(infoOff, pack.data(), packSize)
      || !Unpack(flags & 0x3F, pack.data(), packSize, info.data(), size))
      return false;

    CCursor b(info.data(), info.size());
    b.Take(16);
    const uint32_t numBlocks = b.U32();
    if (!b.ok || numBlocks > size / 10) return false;
    uint64_t total = 0;
    for (uint32_t i = 0; i < numBlocks; i++)
    {
      CBlock k;
      k.size = b.U32();
      k.packSize = b.U32();
      k.method = b.U16() & 0x3F;
      k.packOff = dataOff;
      k.off = total;
      dataOff += k.packSize;
      total += k.size;
      if (dataOff > fileSize) return false;
      blocks.push_back(k);
    }
    const uint32_t numNodes = b.U32();
    if (!b.ok || numNodes > size / 21) return false;
    for (uint32_t i = 0; i < numNodes; i++)
    {
      CEntry e;
      e.offset = b.U64();
      e.size = b.U64();
      b.U32();
      e.path = b.CStr();
      if (!b.ok || e.offset > total || e.size > total - e.offset) return false;
      entries.push_back(e);
    }
    return true;
  }

  struct CHeader
  {
    uint64_t metaSize, fileSize, dataOffset;
    uint32_t version;
    bool big;
    size_t length;
  };

  inline bool ParseHeader(const uint8_t* p, size_t n, uint64_t realSize, CHeader& h)
  {
    CCursor c(p, n);
    h.metaSize = c.U32();
    h.fileSize = c.U32();
    h.version = c.U32();
    h.dataOffset = c.U32();
    if (!c.ok || h.version < 9 || h.version > 50) return false;
    h.big = c.U8() != 0;
    c.Take(3);
    if (h.version >= 22)
    {
      h.metaSize = c.U32();
      h.fileSize = c.U64();
      h.dataOffset = c.U64();
      c.U64();
    }
    h.length = c.pos;
    return c.ok && h.metaSize > 0 && h.metaSize < realSize
      && h.fileSize <= realSize && h.dataOffset <= h.fileSize;
  }

  inline const char* ClassName(int id)
  {
    switch (id)
    {
    case 1: return "GameObject";
    case 4: return "Transform";
    case 21: return "Material";
    case 23: return "MeshRenderer";
    case 28: return "Texture2D";
    case 33: return "MeshFilter";
    case 43: return "Mesh";
    case 48: return "Shader";
    case 49: return "TextAsset";
    case 74: return "AnimationClip";
    case 83: return "AudioClip";
    case 114: return "MonoBehaviour";
    case 115: return "MonoScript";
    case 128: return "Font";
    case 137: return "SkinnedMeshRenderer";
    case 142: return "AssetBundle";
    case 213: return "Sprite";
    default: return NULL;
    }
  }

  inline bool HasName(int id)
  {
    switch (id)
    {
    case 21: case 28: case 43: case 49: case 74: case 83: case 115: case 128: case 213: return true;
    default: return false;
    }
  }

  inline std::string ReadName(const ReadFunc& read, uint64_t off, uint64_t size, bool big)
  {
    uint8_t buf[4 + 128];
    const size_t n = (size_t)std::min<uint64_t>(size, sizeof(buf));
    if (n < 4 || !read(off, buf, n)) return std::string();
    CCursor c(buf, n);
    c.big = big;
    const uint32_t len = c.U32();
    if (len == 0 || len > size - 4) return std::string();
    std::string s((const char*)buf + 4, std::min<size_t>(len, n - 4));
    for (char& ch : s)
      if ((uint8_t)ch < 32 || strchr("\\/:*?\"<>|", ch))
        ch = '_';
    return s;
  }

  inline void NarrowTextAsset(const ReadFunc& read, CEntry& e, bool big)
  {
    uint8_t b[4];
    auto value = [&]() -> uint32_t {
      CCursor c(b, 4);
      c.big = big;
      return c.U32();
      };
    if (e.size < 8 || !read(e.offset, b, 4)) return;
    const uint64_t at = 4 + (((uint64_t)value() + 3) & ~(uint64_t)3);
    if (at > e.size - 4 || !read(e.offset + at, b, 4)) return;
    const uint32_t len = value();
    if (len > e.size - at - 4) return;
    e.offset += at + 4;
    e.size = len;
    e.textAsset = true;
  }

  inline bool ParseTexture(const ReadFunc& read, const CEntry& e, bool big,
    int major, int minor, CTexture& t)
  {
    const int ver = major * 10 + minor;          
    if (ver < 20182) return false;

    uint64_t pos = 0;
    bool ok = true;
    auto u32 = [&]() -> uint32_t {
      uint8_t b[4];
      if (!ok || e.size - pos < 4 || !read(e.offset + pos, b, 4)) { ok = false; return 0; }
      pos += 4;
      CCursor c(b, 4);
      c.big = big;
      return c.U32();
      };
    auto skip = [&](uint64_t n) {
      if (!ok || n > e.size - pos) ok = false;
      else pos += n;
      };
    auto align = [&]() { if (pos & 3) skip(4 - (pos & 3)); };
    auto skipArray = [&]() { skip(u32()); align(); };

    skipArray();                                 
    if (ver < 60000) skip(8);                    
    else skip(4);                                
    t.width = u32();
    t.height = u32();
    u32();                                       
    if (ver >= 20201) u32();                     
    t.format = u32();
    u32();                                      
    skip(4);                                    
    if (ver >= 20222)
    {
      skipArray();                               
      skip(4);                                   
    }
    skip(11 * 4);                                
    if (ver >= 20202) skipArray();               

    const uint32_t inlineSize = u32();
    const uint64_t inlineAt = pos;
    skip(inlineSize);
    align();

    uint64_t streamOff = u32();
    if (ver >= 20201)
    {
      const uint64_t second = u32();
      streamOff = big ? (streamOff << 32) | second : streamOff | (second << 32);
    }
    const uint32_t streamSize = u32();
    const uint32_t pathLen = u32();
    if (!ok || pathLen > 512 || pathLen > e.size - pos) return false;
    std::string path(pathLen, 0);
    if (pathLen && !read(e.offset + pos, &path[0], pathLen)) return false;
    pos += pathLen;
    align();
    if (!ok || pos != e.size)
    {
      t.format = 0;            
      return false;
    }

    if (!t.width || !t.height || t.width > 16384 || t.height > 16384) return false;
    t.size = MipSize(t.format, t.width, t.height);
    if (!t.size) return false;
    if (inlineSize)
    {
      t.offset = e.offset + inlineAt;
      return t.size <= inlineSize;
    }
    if (path.empty() || t.size > streamSize) return false;
    t.stream = path.substr(path.find_last_of('/') + 1);
    t.offset = streamOff;
    return true;
  }

  inline void UseDds(CEntry& e)
  {
    e.isTexture = true;
    e.size = NUnity::DdsSize(e.tex.format, e.tex.width, e.tex.height);
    e.path.replace(e.path.size() - 4, 4, ".dds");
  }

  inline bool ParseAssets(const ReadFunc& read, uint64_t realSize, std::vector<CEntry>& entries)
  {
    uint8_t head[48] = {};
    CHeader h;
    const size_t headSize = (size_t)std::min<uint64_t>(realSize, sizeof(head));
    if (headSize < 20 || !read(0, head, headSize) || !ParseHeader(head, headSize, realSize, h))
      return false;
    const uint64_t metaEnd = h.length + h.metaSize;
    if (metaEnd > realSize || h.metaSize > (1u << 28)) return false;

    std::vector<uint8_t> meta((size_t)metaEnd);
    if (!read(0, meta.data(), meta.size())) return false;
    CCursor c(meta.data(), meta.size());
    c.pos = h.length;
    c.big = h.big;
    const uint32_t v = h.version;

    const std::string unity = c.CStr();         
    int major = 0, minor = 0;
    sscanf_s(unity.c_str(), "%d.%d", &major, &minor);
    c.U32();                                   
    const bool typeTrees = v >= 13 ? c.U8() != 0 : true;

    const uint32_t numTypes = c.U32();
    if (!c.ok || numTypes > h.metaSize / 4) return false;
    std::vector<int> classes;
    for (uint32_t i = 0; i < numTypes && c.ok; i++)
    {
      const int classId = (int)c.U32();
      classes.push_back(classId);
      if (v >= 16) c.U8();
      if (v >= 17) c.U16();
      if (v >= 13)
      {
        if ((v < 16 && classId < 0) || (v >= 16 && classId == 114))
          c.Take(16);                           
        c.Take(16);                             
      }
      if (!typeTrees) continue;
      if (v >= 12 || v == 10)
      {
        const uint32_t nodes = c.U32(), strings = c.U32();
        c.Take((uint64_t)nodes * (v >= 19 ? 32 : 24));
        c.Take(strings);
      }
      else
      {
        for (uint64_t todo = 1; todo && c.ok; todo--)
        {
          c.CStr();
          c.CStr();
          c.Take(20);
          todo += c.U32();                      
        }
      }
      if (v >= 21)
      {
        const uint32_t deps = c.U32();
        c.Take((uint64_t)deps * 4);
      }
    }

    const bool bigIds = v < 14 && c.U32() != 0;
    const uint32_t numObjects = c.U32();
    if (!c.ok || numObjects > h.metaSize / 12) return false;

    for (uint32_t i = 0; i < numObjects; i++)
    {
      int64_t pathId;
      if (bigIds) pathId = (int64_t)c.U64();
      else if (v < 14) pathId = (int32_t)c.U32();
      else { c.Align(4); pathId = (int64_t)c.U64(); }

      CEntry e;
      const uint64_t start = v >= 22 ? c.U64() : c.U32();
      e.size = c.U32();
      const uint32_t typeId = c.U32();
      int classId;
      if (v < 16)
        classId = c.U16();
      else
      {
        if (typeId >= classes.size()) return false;
        classId = classes[typeId];
      }
      if (v < 11) c.U16();
      if (v >= 11 && v < 17) c.U16();
      if (v == 15 || v == 16) c.U8();
      if (!c.ok || start > realSize - h.dataOffset
        || e.size > realSize - h.dataOffset - start)
        return false;
      e.offset = h.dataOffset + start;

      const char* known = ClassName(classId);
      const std::string cls = known ? known : "Class" + std::to_string(classId);
      std::string name;
      if (HasName(classId))
        name = ReadName(read, e.offset, e.size, h.big);
      if (classId == 49)
        NarrowTextAsset(read, e, h.big);
      e.path = cls + "/" + (name.empty() ? cls : name) + "_" + std::to_string(pathId)
        + (e.textAsset ? ".txt" : ".dat");
      if (classId == 28 && !ParseTexture(read, e, h.big, major, minor, e.tex))
      {
        e.path.insert(e.path.size() - 4, ".fmt" + std::to_string(e.tex.format));
        e.tex = CTexture();
      }
      e.classId = classId;
      e.pathId = pathId;
      e.type = cls;
      ParseExtras(read, e, classId, h.big, major);
      entries.push_back(e);
    }
    LinkMeshFilters(read, entries, h.big);
    DescribeGameObjects(read, entries, h.big);
    DescribeAssets(read, entries, h.big, major);
    return true;
  }
}