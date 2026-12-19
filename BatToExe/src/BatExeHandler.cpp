#define INITGUID
#include "Alloc.h"
#include "ComTry.h"
#include "ICoder.h"
#include "MyCom.h"
#include "IArchive.h"
#include "PropVariant.h"
#include "LzmaDec.h"
#include "RegisterArc.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <fstream>
#include <cstdarg>
#include <cwchar>

#pragma comment(lib, "bcrypt.lib")

namespace {

  using Bytes = std::vector<uint8_t>;

  const size_t kMaxFileSize = 64 << 20;

  struct Resource { std::wstring name; size_t offset; size_t size; };
  struct Section { uint32_t va, rawSize, rawOff, flags; };

  uint16_t get16(const Bytes& f, size_t o)
  {
    if (o + 2 > f.size()) return 0;
    return static_cast<uint16_t>(f[o] | (f[o + 1] << 8));
  }

  uint32_t get32(const Bytes& f, size_t o)
  {
    return get16(f, o) | (static_cast<uint32_t>(get16(f, o + 2)) << 16);
  }

  bool isHexName(const std::wstring& s)
  {
    if (s.size() < 10) return false;
    for (wchar_t c : s)
      if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F')))
        return false;
    return true;
  }

  bool rvaToOffset(const std::vector<Section>& secs, uint32_t rva, size_t& off)
  {
    for (const Section& s : secs)
      if (rva >= s.va && rva - s.va < s.rawSize) {
        off = static_cast<size_t>(s.rawOff) + (rva - s.va);
        return true;
      }
    return false;
  }

  bool parsePe(const Bytes& f, std::vector<Section>& secs,
    std::vector<Resource>& out, size_t& rsrcRaw)
  {
    if (get16(f, 0) != 0x5A4D) {
      return false;
    }
    const size_t pe = get32(f, 0x3C);
    if (pe >= f.size() || get32(f, pe) != 0x4550) {
      return false;
    }

    const uint16_t numSecs = get16(f, pe + 6);
    const size_t opt = pe + 24;
    const uint16_t magic = get16(f, opt);
    if (magic != 0x10B && magic != 0x20B) {
      return false;
    }
    const uint32_t rsrcRva = get32(f, opt + (magic == 0x10B ? 96 : 112) + 16);

    size_t sh = opt + get16(f, pe + 20);
    for (uint16_t i = 0; i < numSecs && sh + 40 <= f.size(); i++, sh += 40) {
      secs.push_back({ get32(f, sh + 12), get32(f, sh + 16),
                       get32(f, sh + 20), get32(f, sh + 36) });
      const Section& s = secs.back();
        i, s.va, s.rawSize, s.rawOff, s.flags;
    }

    size_t base = 0;
    if (!rsrcRva || !rvaToOffset(secs, rsrcRva, base)) {
      return false;
    }
    rsrcRaw = base;

    const uint32_t types = get16(f, base + 12) + get16(f, base + 14);
    for (uint32_t t = 0; t < types; t++) {
      const size_t te = base + 16 + t * 8;
      const uint32_t sub = get32(f, te + 4);
      if (get32(f, te) != 10 || !(sub & 0x80000000)) continue;   // RT_RCDATA

      const size_t dir = base + (sub & 0x7FFFFFFF);
      const uint32_t count = get16(f, dir + 12) + get16(f, dir + 14);
      if (count > 64) {
        return false;
      }

      for (uint32_t n = 0; n < count; n++) {
        const size_t ne = dir + 16 + n * 8;
        const uint32_t nameRef = get32(f, ne);
        const uint32_t langRef = get32(f, ne + 4);
        if (!(nameRef & 0x80000000) || !(langRef & 0x80000000)) {
          return false;
        }

        const size_t str = base + (nameRef & 0x7FFFFFFF);
        const uint16_t len = get16(f, str);
        std::wstring name;
        for (uint16_t c = 0; c < len && c < 64; c++)
          name += static_cast<wchar_t>(get16(f, str + 2 + c * 2));
        if (!isHexName(name)) {
          return false;
        }

        const size_t lang = base + (langRef & 0x7FFFFFFF);
        const size_t entry = base + get32(f, lang + 16 + 4);
        const size_t size = get32(f, entry + 4);
        size_t off = 0;
        if (!rvaToOffset(secs, get32(f, entry), off)) {
          return false;
        }
        if (off > f.size() || size > f.size() - off) {
          return false;
        }
        out.push_back({ name, off, size });
      }
    }
    return out.size() >= 3;
  }

  Bytes rc4(const std::string& key, const Bytes& in)
  {
    uint8_t S[256];
    for (int i = 0; i < 256; ++i) S[i] = static_cast<uint8_t>(i);

    uint8_t j = 0;
    for (int i = 0; i < 256; ++i) {
      j = static_cast<uint8_t>(j + S[i] + key[i % key.size()]);
      std::swap(S[i], S[j]);
    }

    Bytes data = in;
    uint8_t i = 0;
    j = 0;
    for (uint8_t& b : data) {
      ++i;
      j = static_cast<uint8_t>(j + S[i]);
      std::swap(S[i], S[j]);
      b ^= S[static_cast<uint8_t>(S[i] + S[j])];
    }
    return data;
  }

  std::string md5Key(const uint8_t* input)
  {
    uint8_t digest[16] = {};
    const NTSTATUS status = BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0,
      const_cast<PUCHAR>(input), 8, digest, sizeof(digest));
    if (status != 0) {
      return std::string();
    }
    static const char hex[] = "0123456789ABCDEF";
    std::string key;
    for (uint8_t b : digest) { key += hex[b >> 4]; key += hex[b & 15]; }
    return key;
  }

  bool looksLikeBatName(const Bytes& b)
  {
    if (b.size() < 5 || b.back() != 0) return false;
    const char* ext = reinterpret_cast<const char*>(b.data() + b.size() - 5);
    return _stricmp(ext, ".bat") == 0 || _stricmp(ext, ".cmd") == 0;
  }

  bool extractScript(const Bytes& file, std::wstring& outName, Bytes& script)
  {
    std::vector<Section> secs;
    std::vector<Resource> res;
    size_t rsrcRaw = 0;
    if (!parsePe(file, secs, res, rsrcRaw)) {
      return false;
    }

    std::vector<Bytes> blobs;
    for (const Resource& r : res)
      blobs.emplace_back(file.begin() + r.offset, file.begin() + r.offset + r.size);

    std::string key;
    for (int pass = 0; pass < 2 && key.empty(); pass++) {
      for (const Section& s : secs) {
        const bool isCode = (s.flags & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (isCode != (pass == 1)) continue;
        if (rsrcRaw >= s.rawOff && rsrcRaw - s.rawOff < s.rawSize) continue;

        size_t end = static_cast<size_t>(s.rawOff) + s.rawSize;
        if (end > file.size()) end = file.size();


        for (size_t off = s.rawOff; off + 8 <= end && key.empty(); off++) {
          const std::string candidate = md5Key(file.data() + off);
          if (candidate.empty()) return false;
          for (const Bytes& b : blobs)
            if (b.size() <= 260 && looksLikeBatName(rc4(candidate, b))) {
              key = candidate;
              break;
            }
        }
        if (!key.empty()) break;
      }
    }
    if (key.empty()) {
      return false;
    }

    std::string batName;
    script.clear();
    for (const Bytes& b : blobs) {
      const bool zlib = b.size() > 2 && b[0] == 0x78 && b[1] == 0x9C;
      if (b.size() < 2 || zlib) {
        continue;
      }
      const Bytes plain = rc4(key, b);
      if (batName.empty() && b.size() <= 260 && looksLikeBatName(plain)) {
        batName.assign(plain.begin(), plain.end() - 1);
      }
      else if (plain.size() > script.size()) {
        script = plain;
      }
    }
    if (script.empty()) {
      return false;
    }
    if (script.back() == 0) script.pop_back();

    const size_t slash = batName.find_last_of("\\/:");
    if (slash != std::string::npos) batName.erase(0, slash + 1);

    wchar_t wide[261] = {};
    if (!MultiByteToWideChar(CP_ACP, 0, batName.c_str(), -1, wide, 261)) {
      return false;
    }
    outName = wide;
    return true;
  }

  bool readUserStrings(const Bytes& f, std::vector<Bytes>& out)
  {
    if (get16(f, 0) != 0x5A4D) return false;
    const size_t pe = get32(f, 0x3C);
    if (pe >= f.size() || get32(f, pe) != 0x4550) return false;

    const size_t opt = pe + 24;
    const uint16_t magic = get16(f, opt);
    if (magic != 0x10B && magic != 0x20B) return false;

    std::vector<Section> secs;
    const uint16_t numSecs = get16(f, pe + 6);
    size_t sh = opt + get16(f, pe + 20);
    for (uint16_t i = 0; i < numSecs && sh + 40 <= f.size(); i++, sh += 40)
      secs.push_back({ get32(f, sh + 12), get32(f, sh + 16),
                       get32(f, sh + 20), get32(f, sh + 36) });

    const uint32_t clrRva = get32(f, opt + (magic == 0x10B ? 96 : 112) + 14 * 8);
    size_t clr = 0, md = 0;
    if (!clrRva || !rvaToOffset(secs, clrRva, clr)) return false;
    if (!rvaToOffset(secs, get32(f, clr + 8), md)) return false;
    if (get32(f, md) != 0x424A5342) return false;   

    size_t p = md + 16 + get32(f, md + 12);         
    const uint16_t streams = get16(f, p + 2);
    p += 4;

    for (uint16_t i = 0; i < streams && p + 8 < f.size(); i++) {
      const size_t off = md + get32(f, p);
      const size_t size = get32(f, p + 4);
      std::string name;
      for (size_t c = p + 8; c < f.size() && f[c] && name.size() < 32; c++)
        name += static_cast<char>(f[c]);
      p += 8 + ((name.size() + 4) & ~static_cast<size_t>(3));

      if (name != "#US") continue;
      if (off > f.size() || size > f.size() - off) return false;

      const size_t end = off + size;
      size_t q = off;
      while (q < end) {
        size_t len = f[q];
        size_t hdr = 1;
        if ((len & 0xC0) == 0x80) {
          if (q + 2 > end) break;
          len = ((len & 0x3F) << 8) | f[q + 1];
          hdr = 2;
        }
        else if ((len & 0xC0) == 0xC0) {
          if (q + 4 > end) break;
          len = (static_cast<size_t>(len & 0x1F) << 24) | (f[q + 1] << 16) |
            (f[q + 2] << 8) | f[q + 3];
          hdr = 4;
        }
        q += hdr;
        if (len > end - q) break;
        if (len > 1)   
          out.emplace_back(f.begin() + q, f.begin() + q + len - 1);
        q += len;
      }
      return true;
    }
    return false;
  }

  std::string utf16ToUtf8(const Bytes& b)
  {
    std::string out;
    for (size_t i = 0; i + 1 < b.size(); i += 2) {
      uint32_t c = get16(b, i);
      if (c >= 0xD800 && c < 0xDC00 && i + 3 < b.size()) {
        const uint32_t lo = get16(b, i + 2);
        if (lo >= 0xDC00 && lo < 0xE000) {
          c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
          i += 2;
        }
      }
      if (c < 0x80) {
        out += static_cast<char>(c);
      }
      else if (c < 0x800) {
        out += static_cast<char>(0xC0 | (c >> 6));
        out += static_cast<char>(0x80 | (c & 0x3F));
      }
      else if (c < 0x10000) {
        out += static_cast<char>(0xE0 | (c >> 12));
        out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (c & 0x3F));
      }
      else {
        out += static_cast<char>(0xF0 | (c >> 18));
        out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (c & 0x3F));
      }
    }
    return out;
  }

  std::string decodeLiteral(const Bytes& raw)
  {
    bool encoded = true;
    for (uint8_t b : raw)
      if (b == 0) { encoded = false; break; }

    if (!encoded)
      return utf16ToUtf8(raw);

    std::string text(raw.begin(), raw.end());
    if (text.size() >= 2 && text.compare(text.size() - 2, 2, "\xFD\xFF") == 0) {
      text.erase(text.size() - 2);
    }
    return text;
  }

  void undoubleQuotes(std::string& s)
  {
    for (size_t p = s.find("\"\""); p != std::string::npos; p = s.find("\"\"", p + 1))
      s.erase(p, 1);
  }

  bool removeJunk(std::string& s)
  {
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
      const size_t start = i++;
      while (i < s.size() && (static_cast<uint8_t>(s[i]) & 0xC0) == 0x80) i++;
      out.append(s, start, i - start);

      if (i + 12 > s.size() || s[i] != '%' || s[i + 11] != '%') return false;
      for (size_t k = 1; k <= 10; k++)
        if (s[i + k] < 'a' || s[i + k] > 'z') return false;
      i += 12;
    }
    if (out.empty()) return false;
    s.swap(out);
    return true;
  }

  bool removeAlphabet(std::string& s)
  {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (lines.size() < 107) {
      const size_t nl = s.find("\r\n", pos);
      if (nl == std::string::npos) return false;
      lines.push_back(s.substr(pos, nl - pos));
      pos = nl + 2;
    }
    if (lines[0].size() != 16 || lines[0].compare(0, 4, "set ") != 0 ||
      lines[0].compare(14, 2, "=s") != 0)
      return false;

    std::vector<std::pair<std::string, char>> vars;
    for (int n = 0; n < 26; n++) {
      const std::string& line = lines[3 + n * 4];
      const size_t eq = line.rfind('=');
      const size_t space = line.rfind(' ', eq);
      if (eq == std::string::npos || space == std::string::npos || eq + 2 != line.size())
        return false;
      vars.emplace_back("%" + line.substr(space + 1, eq - space - 1) + "%", line[eq + 1]);
    }

    std::string out;
    while (pos < s.size()) {
      bool replaced = false;
      if (s[pos] == '%')
        for (const auto& v : vars)
          if (s.compare(pos, v.first.size(), v.first) == 0) {
            out += v.second;
            pos += v.first.size();
            replaced = true;
            break;
          }
      if (!replaced) out += s[pos++];
    }
    s.swap(out);
    return true;
  }

  bool extractDotNetScript(const Bytes& file, std::wstring& outName, Bytes& script)
  {
    std::vector<Bytes> strings;
    if (!readUserStrings(file, strings)) {
      return false;
    }

    bool marker = false;
    std::string title;
    Bytes literal;
    const std::string titlePrefix = "@echo off && title ";

    for (const Bytes& raw : strings) {
      const std::string text = utf16ToUtf8(raw);
      if (text == "https://github.com/dehoisted/Bat2Exe")
        marker = true;
      else if (text.compare(0, titlePrefix.size(), titlePrefix) == 0 &&
        text.find('\n') == std::string::npos)
        title = text.substr(titlePrefix.size());
      else if (text == "cmd.exe" || text == ".bat" ||
        text == "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        continue;
      else if (raw.size() > literal.size())
        literal = raw;
    }
    if (!marker || literal.empty()) {
      return false;
    }

    std::string text = decodeLiteral(literal);
    undoubleQuotes(text);
    if (removeAlphabet(text));
    else if (removeJunk(text))
    if (text.empty()) return false;

    const std::string cls = " && cls";
    if (title.size() >= cls.size() && title.compare(title.size() - cls.size(), cls.size(), cls) == 0)
      title.erase(title.size() - cls.size());
    for (char& c : title)
      if (static_cast<uint8_t>(c) < 32 || std::strchr("\\/:*?\"<>|", c))
        c = '_';
    if (title.empty() || title.size() > 200) title = "script";
    title += ".bat";

    wchar_t wide[261] = {};
    if (!MultiByteToWideChar(CP_UTF8, 0, title.c_str(), -1, wide, 261)) {
      return false;
    }
    outName = wide;
    script.assign(text.begin(), text.end());
    return true;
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

  bool inflateGzip(const Bytes& in, Bytes& out)
  {
    if (in.size() < 18 || in[3] != 0) return false;
    const size_t size = get32(in, in.size() - 4);
    if (size == 0 || size > kMaxFileSize) return false;
    out.resize(size);
    if (!inflateRaw(in.data() + 10, in.size() - 18, out)) {
      return false;
    }
    return true;
  }

  bool unpackLzma(const Bytes& in, Bytes& out)
  {
    if (in.size() <= 21 || get32(in, 9) != 0) return false;
    const size_t size = get32(in, 5);
    if (size == 0 || size > kMaxFileSize) return false;
    out.resize(size);

    SizeT destLen = size;
    SizeT srcLen = in.size() - 21;
    ELzmaStatus status;
    const SRes res = LzmaDecode(out.data(), &destLen, in.data() + 21, &srcLen,
      in.data(), LZMA_PROPS_SIZE, LZMA_FINISH_ANY, &status, &g_Alloc);
    if (res != SZ_OK || destLen != size) {
      return false;
    }
    return true;
  }

  bool unpackQuickLz(const Bytes& in, Bytes& out)
  {
    if (in.size() < 9 || (in[0] & 2) == 0 || ((in[0] >> 2) & 3) != 3) return false;
    const size_t size = get32(in, 5);
    if (size == 0 || size > kMaxFileSize) return false;

    if ((in[0] & 1) == 0) {          
      if (in.size() - 9 < size) return false;
      out.assign(in.begin() + 9, in.begin() + 9 + size);
      return true;
    }

    out.assign(size, 0);
    size_t src = 9, dst = 0;
    uint32_t cword = 1;
    while (dst < size) {
      if (cword == 1) {
        cword = get32(in, src);
        src += 4;
      }
      const bool isMatch = (cword & 1) != 0;
      cword >>= 1;

      if (isMatch && dst + 10 < size) {
        const uint32_t v = get32(in, src);
        size_t offset, len;
        if ((v & 3) == 0) { offset = (v & 0xFF) >> 2;   len = 3; src += 1; }
        else if ((v & 2) == 0) { offset = (v & 0xFFFF) >> 2; len = 3; src += 2; }
        else if ((v & 1) == 0) { offset = (v & 0xFFFF) >> 6; len = ((v >> 2) & 15) + 3; src += 2; }
        else if ((v & 127) != 3) { offset = (v >> 7) & 0x1FFFF; len = ((v >> 2) & 31) + 2; src += 3; }
        else { offset = v >> 15;           len = ((v >> 7) & 255) + 3; src += 4; }

        if (offset == 0 || offset > dst || len > size - dst) return false;
        for (size_t i = 0; i < len; i++, dst++)
          out[dst] = out[dst - offset];
      }
      else {
        if (src >= in.size()) return false;
        out[dst++] = in[src++];
      }
    }
    return true;
  }

  bool unpackBytepress(const Bytes& file, Bytes& inner)
  {
    std::vector<Bytes> strings;
    if (!readUserStrings(file, strings)) return false;

    bool marker = false;
    for (const Bytes& raw : strings)
      if (utf16ToUtf8(raw) == "bytepress.lib.dll")
        marker = true;
    if (!marker) return false;

    const size_t pe = get32(file, 0x3C);
    const size_t opt = pe + 24;
    std::vector<Section> secs;
    size_t sh = opt + get16(file, pe + 20);
    for (uint16_t i = 0; i < get16(file, pe + 6) && sh + 40 <= file.size(); i++, sh += 40)
      secs.push_back({ get32(file, sh + 12), get32(file, sh + 16),
                       get32(file, sh + 20), get32(file, sh + 36) });

    size_t clr = 0, base = 0;
    const uint32_t clrRva = get32(file, opt + (get16(file, opt) == 0x10B ? 96 : 112) + 14 * 8);
    if (!rvaToOffset(secs, clrRva, clr) || !rvaToOffset(secs, get32(file, clr + 24), base)) {
      return false;
    }

    const size_t len = get32(file, base);
    if (base + 4 > file.size() || len < 4 || len > file.size() - base - 4) {
      return false;
    }
    const Bytes data(file.begin() + base + 4, file.begin() + base + 4 + len);

    bool ok;
    if (data[0] == 0x1F && data[1] == 0x8B) {
      ok = inflateGzip(data, inner);
    }
    else if (data[0] == 0x5D && get32(data, 1) == (1u << 21)) {
      ok = unpackLzma(data, inner);
    }
    else {
      ok = unpackQuickLz(data, inner);
    }
    ok = ok && get16(inner, 0) == 0x5A4D;
    return ok;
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
  std::wstring _name;
  Bytes _script;
  UInt64 _fileSize = 0;
  bool _isOpen = false;
};

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /*maxCheckStartPosition*/, IArchiveOpenCallback* /*callback*/) MY_NO_THROW_DECL_ONLY
{
  try
  {
    Close();

    UInt64 size = 0;
    RINOK(inStream->Seek(0, STREAM_SEEK_END, &size));
    if (size < 1024 || size > kMaxFileSize) {
      return S_FALSE;
    }
    RINOK(inStream->Seek(0, STREAM_SEEK_SET, nullptr));

    Bytes file(static_cast<size_t>(size));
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

    Bytes inner;
    const Bytes& target = unpackBytepress(file, inner) ? inner : file;

    if (!extractDotNetScript(target, _name, _script) &&
      !extractScript(target, _name, _script)) {
      return S_FALSE;
    }

    _fileSize = size;
    _isOpen = true;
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
  _name.clear();
  _script.clear();
  _fileSize = 0;
  _isOpen = false;
  return S_OK;
}

STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
{
  *numItems = _isOpen ? 1 : 0;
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
  if (!_isOpen || index != 0) {
    return E_INVALIDARG;
  }

  NWindows::NCOM::CPropVariant prop;
  switch (propID)
  {
  case kpidPath:
    prop = _name.c_str();
    break;
  case kpidSize:
  case kpidPackSize:
    prop = static_cast<UInt64>(_script.size());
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
  if (!_isOpen || (!allFilesMode && numItems == 0)) {
    return S_OK;
  }
  if (!allFilesMode && (numItems != 1 || indices[0] != 0)) {
    return E_INVALIDARG;
  }

  RINOK(extractCallback->SetTotal(_script.size()));

  const Int32 askMode = testMode ? NArchive::NExtract::NAskMode::kTest : NArchive::NExtract::NAskMode::kExtract;

  CMyComPtr<ISequentialOutStream> outStream;
  RINOK(extractCallback->GetStream(0, &outStream, askMode));
  if (!testMode && !outStream) {
    return S_OK;
  }

  RINOK(extractCallback->PrepareOperation(askMode));

  Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
  size_t done = 0;
  while (outStream && done < _script.size())
  {
    UInt32 written = 0;
    const HRESULT hr = outStream->Write(_script.data() + done, static_cast<UInt32>(_script.size() - done), &written);
    if (hr != S_OK || written == 0)
    {
      opRes = NArchive::NExtract::NOperationResult::kDataError;
      break;
    }
    done += written;
  }

  outStream.Release();
  return extractCallback->SetOperationResult(opRes);
  COM_TRY_END
}

static constexpr const Byte k_Signature[] = { 'M', 'Z' };

API_FUNC_IsArc IsArc_BatExe(const Byte* p, size_t size)
{
  if (size < 2)
    return k_IsArc_Res_NEED_MORE;
  if (p[0] != 'M' || p[1] != 'Z')
    return k_IsArc_Res_NO;
  return k_IsArc_Res_YES;
}

REGISTER_ARC_I(
  "BatExe", "exe", 0, 0xAC,
  k_Signature,
  0,
  NArcInfoFlags::kPureStartOpen,
  IsArc_BatExe,
  0
)