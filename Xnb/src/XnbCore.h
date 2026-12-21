#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace xnb {

using Bytes = std::vector<uint8_t>;
struct Item { std::string name; Bytes data; };

const size_t kMaxSize = 256u << 20;

inline void require(bool ok) { if (!ok) throw std::runtime_error("bad or unsupported XNB"); }

struct Reader
{
  const uint8_t* p;
  size_t size, pos = 0;
  Reader(const uint8_t* d, size_t n) : p(d), size(n) {}

  const uint8_t* take(size_t n) { require(n <= size - pos); const uint8_t* r = p + pos; pos += n; return r; }
  uint8_t u8() { return *take(1); }
  uint32_t u32() { const uint8_t* b = take(4); return b[0] | (b[1] << 8) | (b[2] << 16) | (uint32_t(b[3]) << 24); }
  float f32() { const uint32_t v = u32(); float f; std::memcpy(&f, &v, 4); return f; }
  uint32_t var()
  {
    uint32_t v = 0;
    for (int shift = 0; shift < 35; shift += 7) {
      const uint8_t b = u8();
      v |= uint32_t(b & 0x7F) << shift;
      if (!(b & 0x80)) return v;
    }
    require(false);
    return 0;
  }
  std::string str() { const uint32_t n = var(); const uint8_t* b = take(n); return std::string(b, b + n); }
};

inline void unpackLz4(const uint8_t* src, size_t n, Bytes& out)
{
  Reader in(src, n);
  size_t d = 0;
  auto length = [&](size_t len) {
    if (len == 15) { uint8_t b; do { b = in.u8(); len += b; } while (b == 255); }
    return len;
  };
  while (d < out.size()) {
    const uint8_t token = in.u8();
    const size_t lit = length(token >> 4);
    require(lit <= out.size() - d);
    if (lit) std::memcpy(out.data() + d, in.take(lit), lit);
    d += lit;
    if (d == out.size()) break;
    size_t off = in.u8();
    off |= size_t(in.u8()) << 8;
    size_t len = length(token & 15) + 4;
    require(off != 0 && off <= d && len <= out.size() - d);
    for (; len; len--, d++) out[d] = out[d - off];
  }
}

struct LzxBits
{
  const uint8_t* p;
  size_t size, pos = 0;
  uint32_t buf = 0;
  int count = 0;
  LzxBits(const uint8_t* d, size_t n) : p(d), size(n) {}

  uint32_t bit()
  {
    if (count == 0) {
      require(pos < size + 4);
      const uint32_t lo = pos < size ? p[pos] : 0;
      const uint32_t hi = pos + 1 < size ? p[pos + 1] : 0;
      buf = lo | (hi << 8);
      pos += 2;
      count = 16;
    }
    return (buf >> --count) & 1;
  }
  uint32_t get(int n) { uint32_t v = 0; while (n--) v = (v << 1) | bit(); return v; }
  void align() { if (count == 0) pos += 2; count = 0; }
};

struct LzxTree
{
  uint16_t counts[17] = {};
  uint16_t symbols[512] = {};

  void build(const uint8_t* len, int n)
  {
    std::memset(counts, 0, sizeof(counts));
    for (int i = 0; i < n; i++) { require(len[i] <= 16); counts[len[i]]++; }
    counts[0] = 0;
    uint16_t next[17] = {};
    for (int i = 1; i <= 16; i++) next[i] = uint16_t(next[i - 1] + counts[i - 1]);
    for (int i = 0; i < n; i++)
      if (len[i]) symbols[next[len[i]]++] = uint16_t(i);
  }

  int decode(LzxBits& in) const
  {
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 16; l++) {
      code |= int(in.bit());
      const int n = counts[l];
      if (code - first < n) return symbols[index + code - first];
      index += n;
      first = (first + n) << 1;
      code <<= 1;
    }
    require(false);
    return 0;
  }
};

class LzxDecoder
{
public:
  explicit LzxDecoder(Bytes& out) : _out(out) {}

  void frame(const uint8_t* src, size_t n, size_t frameSize)
  {
    LzxBits in(src, n);
    require(frameSize <= _out.size() - _d);
    const size_t end = _d + frameSize;
    if (!_started) {
      require(in.bit() == 0); 
      _started = true;
    }
    while (_d < end) {
      if (_left == 0) header(in);
      size_t run = std::min(_left, end - _d);
      _left -= run;
      if (_type == 3) {
        require(run <= in.size - std::min(in.pos, in.size));
        std::memcpy(_out.data() + _d, in.p + in.pos, run);
        in.pos += run;
        _d += run;
        if (_left == 0 && (_blockSize & 1)) in.pos++;
        continue;
      }
      while (run) {
        const int sym = _main.decode(in);
        if (sym < 256) { _out[_d++] = uint8_t(sym); run--; continue; }
        const int m = sym - 256, slot = m >> 3;
        size_t len = m & 7;
        if (len == 7) len += _length.decode(in);
        len += 2;
        uint32_t off;
        if (slot == 0) off = _r0;
        else if (slot == 1) { off = _r1; _r1 = _r0; _r0 = off; }
        else if (slot == 2) { off = _r2; _r2 = _r0; _r0 = off; }
        else {
          const int extra = slot < 4 ? 0 : slot / 2 - 1;
          uint32_t base = slot < 4 ? slot : (2u + (slot & 1)) << extra;
          if (_type == 2 && extra >= 3) {
            base += in.get(extra - 3) << 3;
            base += _aligned.decode(in);
          }
          else base += in.get(extra);
          off = base - 2;
          _r2 = _r1; _r1 = _r0; _r0 = off;
        }
        require(off != 0 && off <= _d && len <= run);
        run -= len;
        for (; len; len--, _d++) _out[_d] = _out[_d - off];
      }
    }
  }

  size_t produced() const { return _d; }

private:
  Bytes& _out;
  size_t _d = 0, _left = 0, _blockSize = 0;
  int _type = 0;
  bool _started = false;
  uint32_t _r0 = 1, _r1 = 1, _r2 = 1;
  uint8_t _mainLen[512] = {};
  uint8_t _lenLen[249] = {};
  LzxTree _main, _length, _aligned;

  void readLengths(LzxBits& in, uint8_t* len, int first, int last)
  {
    uint8_t pre[20];
    for (uint8_t& v : pre) v = uint8_t(in.get(4));
    LzxTree tree;
    tree.build(pre, 20);
    for (int x = first; x < last;) {
      int z = tree.decode(in), repeat = 1;
      uint8_t value = 0;
      if (z == 17) repeat = 4 + in.get(4);
      else if (z == 18) repeat = 20 + in.get(5);
      else {
        if (z == 19) { repeat = 4 + in.get(1); z = tree.decode(in); }
        require(z <= 16);
        value = uint8_t((len[x] + 17 - z) % 17);
      }
      require(repeat <= last - x);
      while (repeat--) len[x++] = value;
    }
  }

  void header(LzxBits& in)
  {
    _type = int(in.get(3));
    _blockSize = in.get(16) << 8;
    _blockSize |= in.get(8);
    _left = _blockSize;
    require(_type >= 1 && _type <= 3 && _left != 0);
    if (_type == 3) {
      in.align();
      Reader r(in.p, in.size);
      require(in.pos <= in.size);
      r.pos = in.pos;
      _r0 = r.u32(); _r1 = r.u32(); _r2 = r.u32();
      in.pos = r.pos;
      return;
    }
    if (_type == 2) {
      uint8_t a[8];
      for (uint8_t& v : a) v = uint8_t(in.get(3));
      _aligned.build(a, 8);
    }
    readLengths(in, _mainLen, 0, 256);
    readLengths(in, _mainLen, 256, 512);
    _main.build(_mainLen, 512);
    readLengths(in, _lenLen, 0, 249);
    _length.build(_lenLen, 249);
  }
};

inline void unpackLzx(const uint8_t* src, size_t n, Bytes& out)
{
  Reader in(src, n);
  LzxDecoder lzx(out);
  while (lzx.produced() < out.size()) {
    size_t frame = 0x8000, block = in.u8();
    if (block == 0xFF) {
      frame = size_t(in.u8()) << 8;
      frame |= in.u8();
      block = in.u8();
    }
    block = (block << 8) | in.u8();
    require(frame != 0 && block != 0);
    lzx.frame(in.take(block), block, frame);
  }
}

inline void putBe(Bytes& b, uint32_t v) { for (int s = 24; s >= 0; s -= 8) b.push_back(uint8_t(v >> s)); }

inline void pngChunk(Bytes& png, const char* type, const Bytes& data)
{
  putBe(png, uint32_t(data.size()));
  const size_t start = png.size();
  png.insert(png.end(), type, type + 4);
  png.insert(png.end(), data.begin(), data.end());
  uint32_t table[256];
  for (uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    table[i] = c;
  }
  uint32_t crc = ~0u;
  for (size_t i = start; i < png.size(); i++) crc = table[(crc ^ png[i]) & 255] ^ (crc >> 8);
  putBe(png, ~crc);
}

inline Bytes writePng(const Bytes& rgba, uint32_t w, uint32_t h)
{
  Bytes raw;
  for (uint32_t y = 0; y < h; y++) {
    raw.push_back(0);
    raw.insert(raw.end(), rgba.begin() + size_t(y) * w * 4, rgba.begin() + size_t(y + 1) * w * 4);
  }
  Bytes z = { 0x78, 0x01 };
  for (size_t p = 0; p < raw.size();) {
    const size_t n = std::min<size_t>(65535, raw.size() - p);
    z.push_back(p + n == raw.size() ? 1 : 0);
    z.push_back(uint8_t(n)); z.push_back(uint8_t(n >> 8));
    z.push_back(uint8_t(~n)); z.push_back(uint8_t(~n >> 8));
    z.insert(z.end(), raw.begin() + p, raw.begin() + p + n);
    p += n;
  }
  uint32_t a = 1, b = 0;
  for (uint8_t c : raw) { a = (a + c) % 65521; b = (b + a) % 65521; }
  putBe(z, (b << 16) | a);

  Bytes png = { 0x89, 'P', 'N', 'G', 13, 10, 26, 10 }, ihdr;
  putBe(ihdr, w); putBe(ihdr, h);
  const uint8_t tail[5] = { 8, 6, 0, 0, 0 };
  ihdr.insert(ihdr.end(), tail, tail + 5);
  pngChunk(png, "IHDR", ihdr);
  pngChunk(png, "IDAT", z);
  pngChunk(png, "IEND", Bytes());
  return png;
}

inline void color565(uint16_t c, uint8_t* o)
{
  o[0] = uint8_t(((c >> 11) * 255 + 15) / 31);
  o[1] = uint8_t((((c >> 5) & 63) * 255 + 31) / 63);
  o[2] = uint8_t(((c & 31) * 255 + 15) / 31);
  o[3] = 255;
}

inline Bytes decodeDxt(const uint8_t* src, size_t n, uint32_t w, uint32_t h, int kind)
{
  Reader in(src, n);
  Bytes out(size_t(w) * h * 4);
  for (uint32_t by = 0; by < h; by += 4)
    for (uint32_t bx = 0; bx < w; bx += 4) {
      const uint8_t* alpha = kind == 1 ? nullptr : in.take(8);
      const uint8_t* b = in.take(8);
      const uint16_t c0 = uint16_t(b[0] | (b[1] << 8)), c1 = uint16_t(b[2] | (b[3] << 8));
      uint8_t pal[4][4];
      color565(c0, pal[0]);
      color565(c1, pal[1]);
      const bool four = kind != 1 || c0 > c1;
      for (int k = 0; k < 4; k++) {
        pal[2][k] = uint8_t(four ? (2 * pal[0][k] + pal[1][k]) / 3 : (pal[0][k] + pal[1][k]) / 2);
        pal[3][k] = uint8_t(four ? (pal[0][k] + 2 * pal[1][k]) / 3 : 0);
      }
      uint64_t abits = 0;
      uint8_t a[8] = {};
      if (kind == 5) {
        a[0] = alpha[0]; a[1] = alpha[1];
        for (int i = 2; i < 8; i++)
          a[i] = a[0] > a[1] ? uint8_t(((8 - i) * a[0] + (i - 1) * a[1]) / 7)
               : i < 6 ? uint8_t(((6 - i) * a[0] + (i - 1) * a[1]) / 5)
               : uint8_t(i == 6 ? 0 : 255);
        for (int i = 0; i < 6; i++) abits |= uint64_t(alpha[2 + i]) << (8 * i);
      }
      for (uint32_t i = 0; i < 16; i++) {
        const uint32_t x = bx + i % 4, y = by + i / 4;
        if (x >= w || y >= h) continue;
        uint8_t* o = &out[(size_t(y) * w + x) * 4];
        std::memcpy(o, pal[(b[4 + i / 4] >> (2 * (i % 4))) & 3], 4);
        if (kind == 3) o[3] = uint8_t(((alpha[i / 2] >> (4 * (i & 1))) & 15) * 17);
        if (kind == 5) o[3] = a[(abits >> (3 * i)) & 7];
      }
    }
  return out;
}

inline Bytes readTexture(Reader& r, int version)
{
  const uint32_t fmt = r.u32(), w = r.u32(), h = r.u32(), mips = r.u32();
  require(w && h && w <= 8192 && h <= 8192 && mips && mips <= 16);
  const uint32_t n = r.u32();
  const uint8_t* src = r.take(n);
  for (uint32_t i = 1; i < mips; i++) r.take(r.u32());

  int kind;   
  if (version >= 5) {
    require(fmt == 0 || (fmt >= 4 && fmt <= 6));
    kind = fmt == 0 ? 0 : int(fmt - 4) * 2 + 1;
  }
  else {     
    require(fmt == 1 || fmt == 28 || fmt == 30 || fmt == 32);
    kind = fmt == 1 ? 0 : fmt == 28 ? 1 : fmt == 30 ? 3 : 5;
  }

  if (kind) return writePng(decodeDxt(src, n, w, h, kind), w, h);
  require(n == size_t(w) * h * 4);
  Bytes px(src, src + n);
  if (version < 5)   
    for (size_t i = 0; i < px.size(); i += 4) std::swap(px[i], px[i + 2]);
  return writePng(px, w, h);
}

inline Bytes readSound(Reader& r)
{
  const uint32_t fn = r.u32();
  require(fn >= 16 && fn <= 1024);
  const uint8_t* fmt = r.take(fn);
  const uint32_t dn = r.u32();
  const uint8_t* data = r.take(dn);

  Bytes wav;
  auto le = [&](uint32_t v) { for (int s = 0; s < 32; s += 8) wav.push_back(uint8_t(v >> s)); };
  auto tag = [&](const char* t) { wav.insert(wav.end(), t, t + 4); };
  tag("RIFF"); le(20 + fn + (fn & 1) + dn + (dn & 1)); tag("WAVE");
  tag("fmt "); le(fn); wav.insert(wav.end(), fmt, fmt + fn); if (fn & 1) wav.push_back(0);
  tag("data"); le(dn); wav.insert(wav.end(), data, data + dn); if (dn & 1) wav.push_back(0);
  return wav;
}

struct Vec3 { float x, y, z; };
struct Matrix { float m[16]; };
struct Part { uint32_t baseVertex, numVertices, start, prims, vb, ib, fx, bone; };
struct Element { uint32_t offset, format, usage, index; };
struct Vertices { uint32_t stride = 0, count = 0; const uint8_t* data = nullptr; std::vector<Element> el; };
struct Indices { bool is16 = true; uint32_t bytes = 0; const uint8_t* data = nullptr; };
struct Material { std::string texture; Vec3 diffuse{ 1, 1, 1 }; float alpha = 1; };

inline Vec3 vec3(Reader& r) { Vec3 v; v.x = r.f32(); v.y = r.f32(); v.z = r.f32(); return v; }

inline Matrix multiply(const Matrix& a, const Matrix& b)
{
  Matrix c{};
  for (int i = 0; i < 4; i++)
    for (int j = 0; j < 4; j++)
      for (int k = 0; k < 4; k++) c.m[i * 4 + j] += a.m[i * 4 + k] * b.m[k * 4 + j];
  return c;
}

inline Vec3 transform(const Vec3& v, const Matrix& t, float w)
{
  const float* m = t.m;
  return { v.x * m[0] + v.y * m[4] + v.z * m[8] + w * m[12],
           v.x * m[1] + v.y * m[5] + v.z * m[9] + w * m[13],
           v.x * m[2] + v.y * m[6] + v.z * m[10] + w * m[14] };
}

inline std::string baseName(const std::string& s)
{
  const size_t slash = s.find_last_of("\\/");
  return slash == std::string::npos ? s : s.substr(slash + 1);
}

inline std::string num(float f) { char b[32]; std::snprintf(b, sizeof(b), "%.7g", f); return b; }

inline void readModel(Reader& r, const std::vector<std::string>& readers, uint32_t shared,
  const std::string& stem, std::vector<Item>& items)
{
  auto readerName = [&](uint32_t id) { require(id >= 1 && id <= readers.size()); return readers[id - 1]; };
  auto name = [&]() { const uint32_t id = r.var(); if (id) { require(readerName(id) == "StringReader"); r.str(); } };
  auto noTag = [&]() { require(r.var() == 0); };   

  const uint32_t bones = r.u32();
  require(bones <= 10000);
  std::vector<Matrix> local(bones);
  std::vector<uint32_t> parent(bones);
  auto boneRef = [&]() -> uint32_t { return bones < 255 ? r.u8() : r.u32(); };
  for (Matrix& m : local) { name(); for (float& f : m.m) f = r.f32(); }
  for (uint32_t i = 0; i < bones; i++) {
    parent[i] = boneRef();                         
    for (uint32_t c = r.u32(); c; c--) boneRef();
  }

  std::vector<Part> parts;
  const uint32_t meshes = r.u32();
  require(meshes <= 10000);
  for (uint32_t i = 0; i < meshes; i++) {
    name();
    const uint32_t bone = boneRef();
    r.take(16);                                    
    noTag();
    for (uint32_t n = r.u32(); n; n--) {
      Part p;
      p.baseVertex = r.u32(); p.numVertices = r.u32(); p.start = r.u32(); p.prims = r.u32();
      noTag();
      p.vb = r.var(); p.ib = r.var(); p.fx = r.var();
      p.bone = bone;
      parts.push_back(p);
      require(parts.size() <= 10000);
    }
  }
  boneRef();
  noTag();

  std::map<uint32_t, Vertices> vbs;
  std::map<uint32_t, Indices> ibs;
  std::map<uint32_t, Material> materials;
  for (uint32_t id = 1; id <= shared; id++) {
    const uint32_t type = r.var();
    if (!type) continue;
    const std::string t = readerName(type);
    if (t == "VertexBufferReader") {
      Vertices& v = vbs[id];
      v.stride = r.u32();
      const uint32_t n = r.u32();
      require(v.stride && v.stride <= 1024 && n <= 64);
      for (uint32_t i = 0; i < n; i++) {
        Element e;
        e.offset = r.u32(); e.format = r.u32(); e.usage = r.u32(); e.index = r.u32();
        v.el.push_back(e);
      }
      v.count = r.u32();
      require(v.count <= kMaxSize / v.stride);
      v.data = r.take(size_t(v.count) * v.stride);
    }
    else if (t == "IndexBufferReader") {
      Indices& ib = ibs[id];
      ib.is16 = r.u8() != 0;
      ib.bytes = r.u32();
      ib.data = r.take(ib.bytes);
    }
    else if (t == "BasicEffectReader" || t == "SkinnedEffectReader") {
      Material& m = materials[id];
      m.texture = r.str();
      if (t == "SkinnedEffectReader") r.u32();     
      m.diffuse = vec3(r);
      vec3(r); vec3(r); r.f32();                  
      m.alpha = r.f32();
      if (t == "BasicEffectReader") r.u8();       
    }
    else break;   
  }

  std::string obj = "mtllib " + stem + ".mtl\n", mtl;
  for (const auto& kv : materials) {
    const Material& m = kv.second;
    mtl += "newmtl mat" + std::to_string(kv.first) + "\nKd " + num(m.diffuse.x) + " " +
      num(m.diffuse.y) + " " + num(m.diffuse.z) + "\nd " + num(m.alpha) + "\n";
    if (!m.texture.empty()) mtl += "map_Kd " + baseName(m.texture) + ".png\n";
  }

  size_t vBase = 1, tBase = 1, nBase = 1;
  for (size_t pi = 0; pi < parts.size(); pi++) {
    const Part& p = parts[pi];
    if (!p.prims) continue;
    require(vbs.count(p.vb) && ibs.count(p.ib));
    const Vertices& v = vbs[p.vb];
    const Indices& ib = ibs[p.ib];
    require(p.baseVertex <= v.count && p.numVertices <= v.count - p.baseVertex);

    Matrix world{};
    world.m[0] = world.m[5] = world.m[10] = world.m[15] = 1;
    uint32_t bone = p.bone;
    for (uint32_t depth = 0; bone && depth <= bones; depth++) {
      require(bone <= bones);
      world = multiply(world, local[bone - 1]);
      bone = parent[bone - 1];
    }

    auto find = [&](uint32_t usage, uint32_t format) -> const Element* {
      const uint32_t bytes = (format + 1) * 4;
      for (const Element& e : v.el)
        if (e.usage == usage && e.index == 0 && e.format == format &&
          e.offset <= v.stride && bytes <= v.stride - e.offset) return &e;
      return nullptr;
    };
    const Element* pos = find(0, 2);
    const Element* uv = find(2, 1);
    const Element* nrm = find(3, 2);
    require(pos != nullptr);

    obj += "g part" + std::to_string(pi) + "\n";
    if (materials.count(p.fx)) obj += "usemtl mat" + std::to_string(p.fx) + "\n";
    for (uint32_t i = 0; i < p.numVertices; i++) {
      const uint8_t* vertex = v.data + size_t(p.baseVertex + i) * v.stride;
      Reader a(vertex + pos->offset, 12);
      const Vec3 q = transform(vec3(a), world, 1);
      obj += "v " + num(q.x) + " " + num(q.y) + " " + num(q.z) + "\n";
      if (uv) {
        Reader b(vertex + uv->offset, 8);
        const float u = b.f32(), w = b.f32();
        obj += "vt " + num(u) + " " + num(1 - w) + "\n";   
      }
      if (nrm) {
        Reader b(vertex + nrm->offset, 12);
        Vec3 d = transform(vec3(b), world, 0);
        const float len = std::sqrt(d.x * d.x + d.y * d.y + d.z * d.z);
        if (len > 0) { d.x /= len; d.y /= len; d.z /= len; }
        obj += "vn " + num(d.x) + " " + num(d.y) + " " + num(d.z) + "\n";
      }
    }

    const uint32_t width = ib.is16 ? 2 : 4;
    require(p.prims <= ib.bytes / width / 3 && p.start <= ib.bytes / width - p.prims * 3);
    for (uint32_t t = 0; t < p.prims; t++) {
      uint32_t x[3];
      for (int k = 0; k < 3; k++) {
        const uint8_t* s = ib.data + size_t(p.start + t * 3 + k) * width;
        x[k] = s[0] | (s[1] << 8);
        if (width == 4) x[k] |= (s[2] << 16) | (uint32_t(s[3]) << 24);
        require(x[k] < p.numVertices);
      }
      std::swap(x[1], x[2]);   
      obj += "f";
      for (uint32_t i : x) {
        obj += " " + std::to_string(vBase + i);
        if (uv || nrm) obj += "/" + (uv ? std::to_string(tBase + i) : "");
        if (nrm) obj += "/" + std::to_string(nBase + i);
      }
      obj += "\n";
    }
    vBase += p.numVertices;
    if (uv) tBase += p.numVertices;
    if (nrm) nBase += p.numVertices;
    require(obj.size() <= kMaxSize);
  }
  items.push_back({ stem + ".obj", Bytes(obj.begin(), obj.end()) });
  items.push_back({ stem + ".mtl", Bytes(mtl.begin(), mtl.end()) });
}

inline bool extract(const Bytes& file, const std::string& stem, std::vector<Item>& items)
{
  items.clear();
  Bytes body;
  int version;
  char platform;
  try {
    Reader h(file.data(), file.size());
    require(std::memcmp(h.take(3), "XNB", 3) == 0);
    platform = char(h.u8());
    version = h.u8();
    const uint8_t flags = h.u8();
    const uint32_t total = h.u32();
    require((version == 4 || version == 5) && total == file.size());
    if (flags & 0xC0) {
      const uint32_t size = h.u32();
      require(size && size <= kMaxSize);
      body.resize(size);
      if (flags & 0x80) unpackLzx(file.data() + h.pos, file.size() - h.pos, body);
      else unpackLz4(file.data() + h.pos, file.size() - h.pos, body);
    }
    else body.assign(file.begin() + h.pos, file.end());
  }
  catch (const std::exception&) { return false; }

  try {
    require(platform != 'x');   
    Reader r(body.data(), body.size());
    const uint32_t count = r.var();
    require(count && count <= 1000);
    std::vector<std::string> readers;
    for (uint32_t i = 0; i < count; i++) {
      std::string n = r.str();
      r.u32();
      n = n.substr(0, n.find_first_of(",["));            
      readers.push_back(n.substr(n.find_last_of('.') + 1));
    }
    const uint32_t shared = r.var();
    const uint32_t id = r.var();
    require(shared <= 10000 && id >= 1 && id <= count);
    const std::string type = readers[id - 1];

    if (type == "Texture2DReader")
      items.push_back({ stem + ".png", readTexture(r, version) });
    else if (type == "SpriteFontReader") {
      const uint32_t tex = r.var();
      require(tex >= 1 && tex <= count && readers[tex - 1] == "Texture2DReader");
      items.push_back({ stem + ".png", readTexture(r, version) });
    }
    else if (type == "SoundEffectReader")
      items.push_back({ stem + ".wav", readSound(r) });
    else if (type == "ModelReader" && version == 5)
      readModel(r, readers, shared, stem, items);
  }
  catch (const std::exception&) { items.clear(); }

  if (items.empty()) items.push_back({ stem + ".bin", body });
  return true;
}

}  // namespace xnb
