#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <map>
#include <string>
#include <vector>

// Mesh -> .obj, AudioClip -> .fsb, Font -> .ttf/.otf (Unity 2019 and newer)

namespace NUnity {

  struct CSubMesh { uint32_t firstByte, count, topology, baseVertex; };
  struct CChannel { uint8_t stream, offset, format, dim; };

  struct CPacked                        // Unity packed bit vector
  {
    uint32_t count = 0, bits = 0;
    float range = 0, start = 0;
    uint64_t at = 0, size = 0;          // position inside the mesh object
  };

  struct CMesh
  {
    uint32_t vertexCount = 0;
    bool index32 = false, big = false;
    bool compressed = false;
    int major = 0;
    CPacked verts, uvs, normals, signs, tris;
    uint32_t uvInfo = 0;
    std::string mtllib;                 // .mtl used by this .obj
    std::vector<std::string> materials; // one per submesh
    std::string text;                   // ready-made file (MeshRenderer .mtl)
    std::vector<CSubMesh> subs;
    std::vector<CChannel> channels;
    uint64_t indexAt = 0, indexSize = 0;
    uint64_t dataAt = 0, dataSize = 0;
    std::string stream;                 // set when vertices live in a .resS file
  };

  inline uint32_t GetUInt(const uint8_t* p, unsigned n, bool big)
  {
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++)
      v |= (uint32_t)p[big ? n - 1 - i : i] << (8 * i);
    return v;
  }

  struct CData
  {
    const uint8_t* p;
    size_t size, pos;
    bool big, ok;
    CData(const uint8_t* data, size_t n, bool isBig) : p(data), size(n), pos(0), big(isBig), ok(true) {}

    const uint8_t* Take(uint64_t n)
    {
      if (!ok || n > size - pos) { ok = false; return NULL; }
      const uint8_t* r = p + pos;
      pos += (size_t)n;
      return r;
    }
    uint32_t U8() { const uint8_t* b = Take(1); return b ? *b : 0; }
    uint32_t U32() { const uint8_t* b = Take(4); return b ? GetUInt(b, 4, big) : 0; }
    uint64_t U64()
    {
      const uint64_t a = U32(), b = U32();
      return big ? (a << 32) | b : a | (b << 32);
    }
    void Align() { if (pos & 3) Take(4 - (pos & 3)); }
    void Array(uint64_t stride) { const uint64_t n = U32(); Take(n * stride); }
    std::string Str()
    {
      const uint32_t n = U32();
      const uint8_t* b = Take(n);
      std::string s;
      if (b) s.assign((const char*)b, n);
      Align();
      return s;
    }
  };

  inline bool ParseMesh(const uint8_t* obj, size_t size, bool big, int major, CMesh& m)
  {
    if (major < 2019) return false;
    CData c(obj, size, big);
    m.big = big;
    c.Str();                                       
    const uint32_t numSubs = c.U32();
    if (!c.ok || numSubs > size / 48) return false;
    for (uint32_t i = 0; i < numSubs; i++)
    {
      CSubMesh s;
      s.firstByte = c.U32();
      s.count = c.U32();
      s.topology = c.U32();
      s.baseVertex = c.U32();
      c.Take(32);                                  
      m.subs.push_back(s);
    }

    c.Array(40);                                   // blend shape vertices
    c.Array(12);                                   // blend shapes
    const uint32_t numShapeChannels = c.U32();
    for (uint32_t i = 0; i < numShapeChannels && c.ok; i++)
    {
      c.Str();
      c.Take(12);
    }
    c.Array(4);                                    // blend weights
    c.Array(64);                                   // bind poses
    c.Array(4);                                    // bone name hashes
    c.Take(4);                                     // root bone hash
    c.Array(24);                                   // bone bounds
    c.Array(4);                                    // variable bone weights

    const uint32_t compression = c.U8();
    m.compressed = compression != 0;
    m.major = major;
    c.Take(3);                                     // readable, keep vertices, keep indices

    m.index32 = c.U32() != 0;
    m.indexSize = c.U32();
    m.indexAt = c.pos;
    c.Take(m.indexSize);
    c.Align();

    m.vertexCount = c.U32();
    const uint32_t numChannels = c.U32();
    if (!c.ok || numChannels > 32) return false;
    for (uint32_t i = 0; i < numChannels; i++)
    {
      CChannel ch;
      ch.stream = (uint8_t)c.U8();
      ch.offset = (uint8_t)c.U8();
      ch.format = (uint8_t)c.U8();
      ch.dim = (uint8_t)(c.U8() & 0xF);
      m.channels.push_back(ch);
    }
    m.dataSize = c.U32();
    m.dataAt = c.pos;
    c.Take(m.dataSize);
    c.Align();

    if (!c.ok) return false;
    if (!compression)
    {
      if (!m.vertexCount || m.vertexCount > 10000000u) return false;
      if (m.dataSize) return true;
    }

    auto packed = [&](bool isFloat) {
      CPacked p;
      p.count = c.U32();
      if (isFloat)
      {
        const uint32_t r = c.U32(), st = c.U32();
        memcpy(&p.range, &r, 4);
        memcpy(&p.start, &st, 4);
      }
      p.size = c.U32();
      p.at = c.pos;
      c.Take(p.size);
      c.Align();
      p.bits = c.U8();
      c.Align();
      return p;
      };
    m.verts = packed(true);
    m.uvs = packed(true);
    m.normals = packed(true);
    packed(true);                                                  // tangents
    packed(false);                                                 // weights
    m.signs = packed(false);
    packed(false);                                                 // tangent signs
    packed(true);                                                  // colors
    packed(false);                                                 // bone indices
    m.tris = packed(false);
    m.uvInfo = c.U32();

    if (compression)
    {
      m.vertexCount = m.verts.count / 3;
      if (!c.ok || !m.vertexCount || m.vertexCount > 10000000u || m.tris.count < 3) return false;

      const uint64_t vc = m.vertexCount;
      const unsigned uvDim = m.uvInfo ? ((m.uvInfo & 4) ? 1 + (m.uvInfo & 3) : 0) : 2;
      const bool hasNormals = m.normals.count >= vc * 2 && m.signs.count >= vc;
      const bool hasUvs = uvDim >= 2 && m.uvs.count >= vc * uvDim;
      const CChannel none = { 0, 0, 0, 0 };
      m.channels.assign(5, none);
      uint8_t offset = 12;
      m.channels[0].dim = 3;
      if (hasNormals) { m.channels[1].offset = offset; m.channels[1].dim = 3; offset += 12; }
      if (hasUvs) { m.channels[4].offset = offset; m.channels[4].dim = 2; }
      return true;
    }

    c.Take(24);                                                    // bounds
    c.U32();                                                       // usage flags
    if (major >= 2022) c.U32();                                    // cooking options
    c.Array(1); c.Align();                                         // convex collision
    c.Array(1); c.Align();                                         // triangle collision
    c.Take(8);                                                     // metrics

    const uint64_t offset = major >= 2020 ? c.U64() : c.U32();
    const uint32_t streamSize = c.U32();
    const std::string path = c.Str();
    if (!c.ok || c.pos != size || path.empty() || !streamSize) return false;
    m.stream = path.substr(path.find_last_of('/') + 1);
    m.dataAt = offset;
    m.dataSize = streamSize;
    return true;
  }

  inline unsigned FormatSize(unsigned format)
  {
    static const uint8_t s[12] = { 4, 2, 1, 1, 2, 2, 1, 1, 2, 2, 4, 4 };
    return format < 12 ? s[format] : 0;
  }

  inline float Component(const uint8_t* p, unsigned format, bool big)
  {
    switch (format)
    {
    case 0:
    {
      const uint32_t u = GetUInt(p, 4, big);
      float f;
      memcpy(&f, &u, 4);
      return f;
    }
    case 1:
    {
      const unsigned h = GetUInt(p, 2, big), e = (h >> 10) & 31, f = h & 1023;
      const float v = e == 0 ? ldexpf((float)f, -24) : e == 31 ? 0.0f : ldexpf((float)(f | 1024), (int)e - 25);
      return (h & 0x8000) ? -v : v;
    }
    case 2: return p[0] / 255.0f;
    case 3: { const float v = (int8_t)p[0] / 127.0f; return v < -1 ? -1 : v; }
    case 4: return GetUInt(p, 2, big) / 65535.0f;
    case 5: { const float v = (int16_t)GetUInt(p, 2, big) / 32767.0f; return v < -1 ? -1 : v; }
    default: return 0;
    }
  }

  inline bool UnpackInts(const uint8_t* obj, size_t objSize, const CPacked& p, std::vector<uint32_t>& out)
  {
    if (p.bits > 32 || p.count > (1u << 26) || p.at > objSize || p.size > objSize - p.at
      || (uint64_t)p.count * p.bits > p.size * 8)
      return false;
    out.assign(p.count, 0);
    uint64_t bit = p.at * 8;
    for (uint32_t& v : out)
      for (uint32_t i = 0; i < p.bits; i++, bit++)
        v |= (uint32_t)((obj[bit >> 3] >> (bit & 7)) & 1) << i;
    return true;
  }

  inline bool UnpackFloats(const uint8_t* obj, size_t objSize, const CPacked& p, std::vector<float>& out)
  {
    std::vector<uint32_t> raw;
    if (!UnpackInts(obj, objSize, p, raw)) return false;
    const double top = (double)(((uint64_t)1 << p.bits) - 1);
    const double scale = top > 0 ? p.range / top : 0;
    out.resize(raw.size());
    for (size_t i = 0; i < raw.size(); i++)
      out[i] = (float)(p.start + raw[i] * scale);
    return true;
  }

  inline bool Decompress(const CMesh& m, const uint8_t* obj, size_t objSize,
    std::vector<uint8_t>& idx, std::vector<uint8_t>& data)
  {
    if (m.channels.size() < 5) return false;
    const bool hasNormals = m.channels[1].dim != 0, hasUvs = m.channels[4].dim != 0;
    const size_t vc = m.vertexCount;
    std::vector<float> pos, nrm, uv;
    std::vector<uint32_t> sign, tri;
    if (!UnpackFloats(obj, objSize, m.verts, pos) || pos.size() < vc * 3
      || !UnpackInts(obj, objSize, m.tris, tri))
      return false;
    if (hasNormals && (!UnpackFloats(obj, objSize, m.normals, nrm) || !UnpackInts(obj, objSize, m.signs, sign)))
      return false;
    if (hasUvs && !UnpackFloats(obj, objSize, m.uvs, uv))
      return false;

    auto put = [&](std::vector<uint8_t>& out, uint32_t v, unsigned n) {
      for (unsigned i = 0; i < n; i++)
        out.push_back((uint8_t)(v >> (8 * (m.big ? n - 1 - i : i))));
      };
    auto putFloat = [&](float f) {
      uint32_t v;
      memcpy(&v, &f, 4);
      put(data, v, 4);
      };

    const size_t uvDim = m.uvInfo ? 1 + (m.uvInfo & 3) : 2;
    const size_t stride = 12 + (hasNormals ? 12 : 0) + (hasUvs ? 8 : 0);
    data.reserve((vc * stride + 15) & ~(size_t)15);
    for (size_t i = 0; i < vc; i++)
    {
      for (int k = 0; k < 3; k++)
        putFloat(pos[i * 3 + k]);
      if (hasNormals)                              
      {
        float x = nrm[i * 2], y = nrm[i * 2 + 1], z = 0;
        const float zz = 1 - x * x - y * y;
        if (zz >= 0)
          z = sqrtf(zz);
        else
        {
          const float len = sqrtf(x * x + y * y);
          x /= len;
          y /= len;
        }
        putFloat(x);
        putFloat(y);
        putFloat(sign[i] ? z : -z);
      }
      if (hasUvs)
      {
        putFloat(uv[i * uvDim]);
        putFloat(uv[i * uvDim + 1]);
      }
    }

    const unsigned width = m.index32 ? 4 : 2;
    idx.reserve(tri.size() * width);
    for (uint32_t v : tri)
      put(idx, v, width);
    return true;
  }

  inline bool BuildObj(const CMesh& m, const uint8_t* idx, size_t idxSize,
    const uint8_t* data, size_t dataSize, std::string& out)
  {
    if (!m.text.empty())
    {
      out = m.text;
      return true;
    }

    if (m.compressed)                             
    {
      std::vector<uint8_t> plainIdx, plainData;
      if (!Decompress(m, idx, idxSize, plainIdx, plainData)) return false;
      CMesh plain = m;
      plain.compressed = false;
      return BuildObj(plain, plainIdx.data(), plainIdx.size(), plainData.data(), plainData.size(), out);
    }

    uint64_t stride[4] = {}, start[4] = {};
    for (const CChannel& c : m.channels)
      if (c.dim)
      {
        if (c.stream >= 4 || !FormatSize(c.format)) return false;
        stride[c.stream] += c.dim * FormatSize(c.format);
      }
    uint64_t at = 0;
    for (int s = 0; s < 4; s++)
    {
      start[s] = at;
      at += (stride[s] * m.vertexCount + 15) & ~(uint64_t)15;
    }

    auto usable = [&](size_t n, unsigned dim) -> bool {
      if (n >= m.channels.size() || !m.vertexCount) return false;
      const CChannel& c = m.channels[n];
      if (c.dim < dim) return false;
      return start[c.stream] + (uint64_t)(m.vertexCount - 1) * stride[c.stream]
        + c.offset + dim * FormatSize(c.format) <= dataSize;
      };
    if (!usable(0, 3)) return false;
    const bool normals = usable(1, 3), uvs = usable(4, 2);

    out.clear();
    if (!m.mtllib.empty())
      out += "mtllib " + m.mtllib + "\n";
    char line[200];
    auto emit = [&](size_t n, const char* tag, unsigned dim, bool flip) {
      const CChannel& c = m.channels[n];
      for (uint32_t i = 0; i < m.vertexCount; i++)
      {
        const uint8_t* p = data + (size_t)(start[c.stream] + i * stride[c.stream] + c.offset);
        float v[3] = {};
        for (unsigned k = 0; k < dim; k++)
          v[k] = Component(p + k * FormatSize(c.format), c.format, m.big);
        if (flip) v[0] = -v[0];
        if (dim == 2 && !m.mtllib.empty()) v[1] = 1 - v[1];   
        if (dim == 3) snprintf(line, sizeof(line), "%s %.6g %.6g %.6g\n", tag, v[0], v[1], v[2]);
        else snprintf(line, sizeof(line), "%s %.6g %.6g\n", tag, v[0], v[1]);
        out += line;
      }
      };
    emit(0, "v", 3, true);
    if (uvs) emit(4, "vt", 2, false);
    if (normals) emit(1, "vn", 3, true);

    const unsigned width = m.index32 ? 4 : 2;
    bool any = false;
    for (size_t s = 0; s < m.subs.size(); s++)
    {
      const CSubMesh& sub = m.subs[s];
      if (sub.topology != 0) continue;             
      if (sub.firstByte > idxSize || (uint64_t)sub.count * width > idxSize - sub.firstByte) return false;
      snprintf(line, sizeof(line), "g submesh_%u\n", (unsigned)s);
      out += line;
      if (s < m.materials.size() && !m.materials[s].empty())
        out += "usemtl " + m.materials[s] + "\n";
      for (uint32_t t = 0; t + 3 <= sub.count; t += 3)
      {
        out += 'f';
        for (int k = 2; k >= 0; k--)
        {
          const uint64_t v = (uint64_t)GetUInt(idx + sub.firstByte + (t + k) * (size_t)width, width, m.big)
            + sub.baseVertex;
          if (v >= m.vertexCount) return false;
          const unsigned n = (unsigned)v + 1;
          if (uvs && normals) snprintf(line, sizeof(line), " %u/%u/%u", n, n, n);
          else if (uvs) snprintf(line, sizeof(line), " %u/%u", n, n);
          else if (normals) snprintf(line, sizeof(line), " %u//%u", n, n);
          else snprintf(line, sizeof(line), " %u", n);
          out += line;
        }
        out += '\n';
        any = true;
      }
    }
    return any;
  }

  template <class TRead, class TEntry>
  inline void ParseExtras(const TRead& read, TEntry& e, int classId, bool big, int major)
  {
    if (classId != 43 && classId != 83 && classId != 128) return;
    if (e.size > (1u << 28) || e.size < 16) return;
    std::vector<uint8_t> obj((size_t)e.size);
    if (!read(e.offset, obj.data(), obj.size())) return;

    if (classId == 43)                             // Mesh
    {
      CMesh m;
      if (!ParseMesh(obj.data(), obj.size(), big, major, m))
      {
        e.path.insert(e.path.size() - 4, m.compressed ? ".compressed" : ".unsupported");
        return;
      }
      if (m.compressed)                           
      {
        m.indexAt = e.offset;
        m.indexSize = e.size;
        m.dataAt = e.offset;
        m.dataSize = 0;
      }
      else
      {
        m.indexAt += e.offset;
        if (m.stream.empty()) m.dataAt += e.offset;
      }
      e.mesh = m;
      e.isMesh = true;
    }
    else if (classId == 83)                        // AudioClip
    {
      if (major < 5) return;
      CData c(obj.data(), obj.size(), big);
      c.Str();                                     // name
      c.Take(20);                                  // load type, channels, frequency, bits, length
      c.Take(4);                                   // tracker, ambisonic
      c.Take(4);                                   // subsound index
      c.Take(4);                                   // preload, background, legacy 3D
      const std::string path = c.Str();
      const uint64_t offset = c.U64(), size = c.U64();
      if (!c.ok || path.empty() || !size) return;
      e.source = path.substr(path.find_last_of('/') + 1);
      e.srcOffset = offset;
      e.srcSize = size;
    }
    else                                           // Font: find the embedded file
    {
      for (size_t i = 4; i + 12 <= obj.size(); i += 4)
      {
        const uint8_t* p = obj.data() + i;
        const bool ttf = memcmp(p, "\0\1\0\0", 4) == 0;
        if (!ttf && memcmp(p, "OTTO", 4) != 0) continue;
        const uint32_t len = GetUInt(p - 4, 4, big);
        const unsigned tables = (p[4] << 8) | p[5];
        if (len < 1024 || len > obj.size() - i || !tables || tables > 64) continue;
        e.offset += i;
        e.size = len;
        e.path.replace(e.path.size() - 4, 4, ttf ? ".ttf" : ".otf");
        return;
      }
    }
  }

  inline int64_t MainTexture(const uint8_t* obj, size_t size, bool big)
  {
    for (int newKeywords = 0; newKeywords < 2; newKeywords++)   
    {
      CData c(obj, size, big);
      auto strings = [&](unsigned perItem) {
        const uint32_t n = c.U32();
        for (uint32_t i = 0; i < n && c.ok; i++)
          for (unsigned k = 0; k < perItem; k++)
            c.Str();
        };
      c.Str();                                     // name
      c.Take(12);                                  // shader
      if (newKeywords) { strings(1); strings(1); }
      else c.Str();
      c.Take(12);                                  // lightmap flags, instancing, render queue
      strings(2);                                  // tags
      strings(1);                                  // disabled passes

      const uint32_t n = c.U32();
      if (!c.ok || n > 256) continue;
      int64_t first = 0;
      for (uint32_t i = 0; i < n && c.ok; i++)
      {
        const std::string slot = c.Str();
        const uint32_t file = c.U32();
        const int64_t id = (int64_t)c.U64();
        c.Take(16);                                // scale, offset
        if (!c.ok || file || !id) continue;
        if (slot == "_MainTex" || slot == "_BaseMap" || slot == "_BaseColorMap")
          return id;
        if (!first && slot.find("Bump") == std::string::npos && slot.find("Normal") == std::string::npos)
          first = id;
      }
      if (first) return first;
    }
    return 0;
  }

  template <class TRead, class TEntry>
  inline void LinkMeshFilters(const TRead& read, std::vector<TEntry>& entries, bool big)
  {
    auto pathId = [](const std::string& path) {
      return (int64_t)strtoll(path.c_str() + path.find_last_of('_') + 1, NULL, 10);
      };
    auto stem = [](const std::string& path) {       
      const size_t a = path.find('/') + 1;
      std::string s = path.substr(a, path.find('.', path.find_last_of('_')) - a);
      for (char& ch : s)
        if (ch == ' ') ch = '_';
      return s;
      };
    auto load = [&](const TEntry& e) {
      std::vector<uint8_t> data(e.size <= (1u << 20) ? (size_t)e.size : 0);
      if (!data.empty() && !read(e.offset, data.data(), data.size()))
        data.clear();
      return data;
      };

    std::map<int64_t, size_t> meshes, objects, materials, textures;
    for (size_t i = 0; i < entries.size(); i++)
    {
      const std::string& path = entries[i].path;
      if (path.compare(0, 5, "Mesh/") == 0)
        meshes[pathId(path)] = i;
      else if (path.compare(0, 11, "GameObject/") == 0)
        objects[pathId(path)] = i;
      else if (path.compare(0, 9, "Material/") == 0)
        materials[pathId(path)] = i;
      else if (path.compare(0, 10, "Texture2D/") == 0)
        textures[pathId(path)] = i;
    }

    std::map<int64_t, std::string> names;           // GameObject names already read
    std::map<int64_t, std::string> blocks;          // .mtl text per material
    auto objectName = [&](const uint8_t* ref) {     // ref = PPtr to a GameObject
      CData c(ref, 12, big);
      const uint32_t file = c.U32();
      const int64_t id = (int64_t)c.U64();
      const auto object = objects.find(id);
      std::string name;
      if (file || object == objects.end()) return name;
      const auto cached = names.find(id);
      if (cached != names.end()) return cached->second;
      const std::vector<uint8_t> data = load(entries[object->second]);
      if (data.empty()) return name;
      CData d(data.data(), data.size(), big);
      d.Array(12);                                  // components
      d.Take(4);                                    // layer
      name = d.Str().substr(0, 128);
      for (char& ch : name)
        if ((uint8_t)ch < 32 || strchr("\\/:*?\"<>|", ch))
          ch = '_';
      names[id] = name;
      return name;
      };

    struct CRenderer
    {
      std::string mtllib;
      std::vector<std::string> materials;
    };
    std::map<int64_t, CRenderer> renderers;         // by GameObject id

    auto skinnedMesh = [&](const std::vector<uint8_t>& data) -> const TEntry* {
      for (size_t i = 12; i + 16 <= data.size(); i += 4)
      {
        CData c(data.data() + i, data.size() - i, big);
        const uint32_t file = c.U32();
        const auto mesh = meshes.find((int64_t)c.U64());
        if (file || mesh == meshes.end() || !entries[mesh->second].isMesh) continue;
        c.Array(12);                                // bones
        c.Array(4);                                 // blend shape weights
        const size_t left = c.size - c.pos;
        if (c.ok && left >= 36 && left <= 48)
          return &entries[mesh->second];
      }
      return NULL;
      };

    std::vector<TEntry> extra;                      // .mtl files for skinned meshes

    for (TEntry& e : entries)
    {
      const bool skinned = e.path.compare(0, 20, "SkinnedMeshRenderer/") == 0;
      if (!skinned && e.path.compare(0, 13, "MeshRenderer/") != 0) continue;
      const std::vector<uint8_t> data = load(e);
      if (data.size() < 16) continue;

      CRenderer r;
      std::string mtl;
      for (size_t i = 12; i + 16 <= data.size() && r.materials.empty(); i += 4)
      {
        CData c(data.data() + i, data.size() - i, big);
        const uint32_t n = c.U32();
        if (!n || n > 64 || (uint64_t)n * 12 > data.size() - i - 4) continue;
        std::vector<int64_t> ids;
        bool valid = true, any = false;
        for (uint32_t k = 0; k < n && valid; k++)
        {
          const uint32_t file = c.U32();
          const int64_t id = (int64_t)c.U64();
          const bool known = !file && materials.count(id) != 0;
          valid = known || (!file && !id);
          any = any || known;
          ids.push_back(known ? id : 0);
        }
        if (!valid || !any) continue;

        for (int64_t id : ids)
        {
          if (!id) { r.materials.push_back(std::string()); continue; }
          const TEntry& m = entries[materials[id]];
          const std::string name = stem(m.path);
          r.materials.push_back(name);

          std::string& block = blocks[id];          // each material is parsed once
          if (block.empty())
          {
            block = "newmtl " + name + "\nKd 1 1 1\n";
            const std::vector<uint8_t> body = load(m);
            if (!body.empty())
            {
              const auto t = textures.find(MainTexture(body.data(), body.size(), big));
              if (t != textures.end() && entries[t->second].tex.size)
              {
                std::string file = entries[t->second].path;
                file.replace(file.size() - 4, 4, ".dds");
                block += "map_Kd ../" + file + "\n";
              }
            }
          }
          mtl += block;
        }
      }

      const std::string object = objectName(data.data());
      const std::string name = (object.empty() ? std::string(skinned ? "SkinnedMesh" : "MeshRenderer") : object)
        + "_" + std::to_string(pathId(e.path));

      if (skinned)
      {
        const TEntry* mesh = skinnedMesh(data);
        if (!mesh)
        {
          e.path = "SkinnedMeshRenderer/" + name + ".nomesh.dat";
          continue;
        }
        e.mesh = mesh->mesh;
        e.isMesh = true;
        e.path = "SkinnedMeshRenderer/" + name + ".dat";
        if (!r.materials.empty())
        {
          e.mesh.mtllib = name + ".mtl";
          e.mesh.materials = r.materials;
          TEntry file = e;
          file.mesh = CMesh();
          file.mesh.text = mtl;
          extra.push_back(file);
        }
        continue;
      }

      if (r.materials.empty())
      {
        e.path = "MeshRenderer/" + name + ".nomaterials.dat";
        continue;
      }
      e.path = "MeshRenderer/" + name + ".dat";
      r.mtllib = "../MeshRenderer/" + name + ".mtl";
      CData c(data.data(), 12, big);
      if (!c.U32())
        renderers[(int64_t)c.U64()] = r;
      e.mesh.text = mtl;
      e.isMesh = true;
    }

    for (TEntry& e : entries)
    {
      if (e.path.compare(0, 11, "MeshFilter/") != 0) continue;
      uint8_t b[24];
      if (e.size < sizeof(b) || !read(e.offset, b, sizeof(b))) continue;
      CData c(b, sizeof(b), big);
      const uint32_t objectFile = c.U32();
      const int64_t objectId = (int64_t)c.U64();
      const uint32_t meshFile = c.U32();
      const int64_t meshId = (int64_t)c.U64();
      const std::string name = objectName(b);

      const char* tag = "";
      const auto mesh = meshes.find(meshId);
      if (meshFile)
        tag = ".externalmesh";                     
      else if (mesh == meshes.end() || !entries[mesh->second].isMesh)
        tag = ".nomesh";
      else
      {
        e.mesh = entries[mesh->second].mesh;
        e.isMesh = true;
        const auto r = renderers.find(objectId);
        if (!objectFile && r != renderers.end())
        {
          e.mesh.mtllib = r->second.mtllib;
          e.mesh.materials = r->second.materials;
        }
      }
      e.path = "MeshFilter/" + (name.empty() ? std::string("MeshFilter") : name)
        + "_" + std::to_string(pathId(e.path)) + tag + ".dat";
    }

    entries.insert(entries.end(), extra.begin(), extra.end());
  }
}