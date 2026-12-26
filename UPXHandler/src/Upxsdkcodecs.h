#pragma once
#include "LzmaDec.h"
#include "zlibdecoder.h"
#include "Alloc.h"
#include <vector>
#include <cstdint>
#include <cstring>

namespace UpxSdkCodecs {

  inline bool LzmaDecodeRaw(const uint8_t* pSrc, size_t nSrcSize,
    uint8_t lc, uint8_t lp, uint8_t pb,
    std::vector<uint8_t>& out, size_t expectedSize)
  {
    if (lc > 8 || lp > 4 || pb > 4 || expectedSize > 0xFFFFFFFFu)
      return false;

    const uint32_t dictSize = static_cast<uint32_t>(expectedSize);
    Byte props[LZMA_PROPS_SIZE];
    props[0] = static_cast<Byte>((pb * 5 + lp) * 9 + lc);
    for (int i = 0; i < 4; i++)
      props[1 + i] = static_cast<Byte>(dictSize >> (8 * i));

    out.assign(expectedSize, 0);

    SizeT destLen = expectedSize;
    SizeT srcLen = nSrcSize;
    ELzmaStatus status;
    const SRes rc = LzmaDecode(out.data(), &destLen, pSrc, &srcLen,
      props, LZMA_PROPS_SIZE, LZMA_FINISH_ANY, &status, &g_Alloc);

    out.resize(destLen);
    return rc == SZ_OK && destLen == expectedSize;
  }

  inline bool DeflateDecodeRaw(const uint8_t* pSrc, size_t nSrcSize,
    std::vector<uint8_t>& out, size_t expectedSize)
  {
    out.assign(expectedSize, 0);

    ByteVector outVec;
    bytevector_init_fixed(&outVec, out.data(), static_cast<uint32_t>(expectedSize));

    size_t consumed = 0;
    int rc = zlib_decompress_deflate(pSrc, static_cast<uint32_t>(nSrcSize), &outVec, &consumed);

    bool ok = (rc == 0) && (outVec.length == expectedSize);
    out.resize(outVec.length);
    return ok;
  }

} // namespace UpxSdkCodecs