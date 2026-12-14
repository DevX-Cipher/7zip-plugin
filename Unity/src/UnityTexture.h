#pragma once
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>

namespace NUnity {

  struct CTexture
  {
    uint32_t width = 0, height = 0, format = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    std::string stream;
  };

  inline bool IsBlockCompressed(uint32_t format)
  {
    return format == 10 || format == 12 || (format >= 25 && format <= 27);
  }

  inline uint64_t MipSize(uint32_t format, uint64_t w, uint64_t h)
  {
    const uint64_t blocks = ((w + 3) / 4) * ((h + 3) / 4);
    switch (format)
    {
    case 1: case 63: return w * h;
    case 2: case 7: case 13: return w * h * 2;
    case 3: return w * h * 3;
    case 4: case 5: case 14: return w * h * 4;
    case 10: case 26: return blocks * 8;
    case 12: case 25: case 27: return blocks * 16;
    default: return 0;
    }
  }

  inline void WriteU32LE(std::vector<uint8_t>& out, uint32_t v)
  {
    out.push_back((uint8_t)(v & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 24) & 0xFF));
  }

  inline void WriteFourCC(std::vector<uint8_t>& out, const char c[4])
  {
    out.insert(out.end(), c, c + 4);
  }

  inline uint64_t DdsSize(uint32_t format, uint32_t w, uint32_t h)
  {
    const uint32_t header = (format >= 25 && format <= 27) ? 148 : 128;
    return header + MipSize(format, w, h);
  }

  struct CPixelFormat { uint32_t flags, bits, r, g, b, a; };

  inline bool GetPixelFormat(uint32_t format, CPixelFormat& p)
  {
    switch (format)
    {
    case 1:  p = { 0x2,      8, 0, 0, 0, 0xFF }; break;                              // Alpha8
    case 2:  p = { 0x41,    16, 0x0F00, 0x00F0, 0x000F, 0xF000 }; break;             // ARGB4444
    case 3:  p = { 0x40,    24, 0xFF, 0xFF00, 0xFF0000, 0 }; break;                  // RGB24
    case 4:  p = { 0x41,    32, 0xFF, 0xFF00, 0xFF0000, 0xFF000000 }; break;         // RGBA32
    case 5:  p = { 0x41,    32, 0xFF00, 0xFF0000, 0xFF000000, 0xFF }; break;         // ARGB32
    case 7:  p = { 0x40,    16, 0xF800, 0x07E0, 0x001F, 0 }; break;                  // RGB565
    case 13: p = { 0x41,    16, 0xF000, 0x0F00, 0x00F0, 0x000F }; break;             // RGBA4444
    case 14: p = { 0x41,    32, 0xFF0000, 0xFF00, 0xFF, 0xFF000000 }; break;         // BGRA32
    case 63: p = { 0x20000,  8, 0xFF, 0, 0, 0 }; break;                              // R8
    default: return false;
    }
    return true;
  }

  inline bool IsDdsSupported(uint32_t format)
  {
    CPixelFormat p;
    return IsBlockCompressed(format) || GetPixelFormat(format, p);
  }

  inline bool MakeDds(const CTexture& t, const uint8_t* src, size_t srcSize, std::vector<uint8_t>& dds)
  {
    CPixelFormat p = {};
    const bool block = IsBlockCompressed(t.format);
    if ((!block && !GetPixelFormat(t.format, p)) || !src || !t.width || !t.height)
      return false;
    const uint64_t payload = MipSize(t.format, t.width, t.height);
    if (!payload || srcSize < payload)
      return false;

    const char* fourCC = nullptr;
    uint32_t dxgi = 0;
    switch (t.format)
    {
    case 10: fourCC = "DXT1"; break;
    case 12: fourCC = "DXT5"; break;
    case 25: fourCC = "DX10"; dxgi = 98; break;
    case 26: fourCC = "DX10"; dxgi = 80; break;
    case 27: fourCC = "DX10"; dxgi = 83; break;
    }
    if (block)
      p.flags = 0x4; 

    dds.clear();
    dds.reserve((size_t)DdsSize(t.format, t.width, t.height));
    WriteFourCC(dds, "DDS ");
    WriteU32LE(dds, 124);
    WriteU32LE(dds, 0x1007u | (block ? 0x80000u : 0x8u)); 
    WriteU32LE(dds, t.height);
    WriteU32LE(dds, t.width);
    WriteU32LE(dds, block ? (uint32_t)payload : t.width * (p.bits / 8));
    for (int i = 0; i < 13; ++i)
      WriteU32LE(dds, 0); 

    WriteU32LE(dds, 32);
    WriteU32LE(dds, p.flags);
    if (fourCC)
      WriteFourCC(dds, fourCC);
    else
      WriteU32LE(dds, 0);
    for (uint32_t v : { p.bits, p.r, p.g, p.b, p.a })
      WriteU32LE(dds, v);

    for (uint32_t v : { 0x1000u, 0u, 0u, 0u, 0u })
      WriteU32LE(dds, v);
    if (dxgi)
      for (uint32_t v : { dxgi, 3u, 0u, 1u, 0u })
        WriteU32LE(dds, v);

    dds.insert(dds.end(), src, src + (size_t)payload);
    return true;
  }

} // namespace NUnity