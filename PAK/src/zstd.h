#pragma once
#define ZSTD_DEBUG
enum ZstdResult
{
  ZSTD_OK = 0,
  ZSTD_ERR_MAGIC,
  ZSTD_ERR_CORRUPT,
  ZSTD_ERR_NOMEM,
  ZSTD_ERR_PARAM,
  ZSTD_ERR_OUTPUT_TOO_SMALL,
  ZSTD_ERR_NOT_SUPPORTED,
  ZSTD_ERR_CHECKSUM,
};

// ---- Debug output (swap with your platform print if needed) ----
#ifdef ZSTD_DEBUG
#ifdef _WIN32
#include <windows.h>
#include <stdio.h>
static void zdbg(const char* msg)
{
  OutputDebugStringA(msg);
  OutputDebugStringA("\n");
  printf("[ZSTD] %s\n", msg);
  fflush(stdout);
}
#else
#include <unistd.h>
static void zdbg(const char* msg)
{
  size_t len = StrLen(msg);
  write(2, msg, len);
  write(2, "\n", 1);
}
#endif
#else
static inline void zdbg(const char*) {}
#endif

inline void* PlatformAlloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
inline void PlatformFree(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
inline void* sys_alloc(size_t n) { return PlatformAlloc(n); }
inline void memSet(void* d, int v, size_t n) { memset(d, v, n); }
inline void MemCopy(void* d, const void* s, size_t n) { if (n) memcpy(d, s, n); }
inline void mem_copy(void* d, const void* s, size_t n) { MemCopy(d, s, n); }

static inline void zdbg_num(const char* label, long long v)
{
  char tmp[80]; int o = 0;
  const char* p = label;
  while (*p && o < 50) tmp[o++] = *p++;
  tmp[o++] = '=';
  bool neg = v < 0;
  unsigned long long uv = neg ? (unsigned long long)(-v) : (unsigned long long)v;
  char digits[24]; int di = 0;
  if (uv == 0) digits[di++] = '0';
  while (uv) { digits[di++] = '0' + (int)(uv % 10); uv /= 10; }
  if (neg) tmp[o++] = '-';
  while (di > 0) tmp[o++] = digits[--di];
  tmp[o] = 0;
  zdbg(tmp);
}

#if defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_BitScanReverse)

static int zstd_clz(uint32_t x)
{
  if (x == 0) return 32;
  unsigned long idx;
  _BitScanReverse(&idx, x);
  return 31 - (int)idx;
}

#else

static int zstd_clz(uint32_t x)
{
  if (x == 0) return 32;
  return __builtin_clz(x);
}

#endif


struct ZstdBitReader
{
  const uint8_t* src;
  size_t         srcLen;
  size_t         pos;
  uint64_t       bits;
  int            bitsLeft;
};

static void br_init(ZstdBitReader* r, const uint8_t* src, size_t len)
{
  r->src = src; r->srcLen = len; r->pos = 0; r->bits = 0; r->bitsLeft = 0;
}

static inline uint8_t br_byte(ZstdBitReader* r)
{
  if (r->pos >= r->srcLen) return 0;
  return r->src[r->pos++];
}

static inline uint32_t br_read_u32_le(ZstdBitReader* r)
{
  uint32_t v = (uint32_t)br_byte(r);
  v |= (uint32_t)br_byte(r) << 8;
  v |= (uint32_t)br_byte(r) << 16;
  v |= (uint32_t)br_byte(r) << 24;
  return v;
}

static inline uint64_t br_read_u64_le(ZstdBitReader* r)
{
  uint64_t lo = br_read_u32_le(r);
  uint64_t hi = br_read_u32_le(r);
  return lo | (hi << 32);
}

static inline uint32_t br_read_le(ZstdBitReader* r, int bytes)
{
  uint32_t v = 0;
  for (int i = 0; i < bytes; i++)
    v |= (uint32_t)br_byte(r) << (i * 8);
  return v;
}

// ========== FSE tables ==========
#define FSE_MAX_TABLELOG      12
#define FSE_MAX_STATES        (1 << FSE_MAX_TABLELOG)
#define LIT_FSE_MAX_SYMBOLS   256
#define ML_FSE_MAX_SYMBOLS    53
#define OF_FSE_MAX_SYMBOLS    32
#define LL_FSE_MAX_SYMBOLS    36

struct FSEEntry
{
  uint16_t nextState;
  uint8_t  nbBits;
  uint8_t  symbol;
};

struct FSETable
{
  FSEEntry cells[FSE_MAX_STATES];
  int      tableLog;
  int      maxSym;
};

// Matches BIT_DStream_t from the reference zstd library
struct RevBitReader
{
  const uint8_t* start;      // Start of the buffer
  const uint8_t* ptr;        // Current read pointer
  const uint8_t* limitPtr;   // End of the buffer (ptr must not go below this)
  uint64_t       bitContainer; // Current bit container (64-bit)
  unsigned       bitsConsumed; // Number of bits consumed from bitContainer
};

// Initialize the bitstream (matches BIT_initDStream)
static bool rbr_init(RevBitReader* r, const uint8_t* src, size_t size)
{
  if (size == 0) return false;

  r->start = src;
  r->limitPtr = src + size;

  if (size >= 8)
  {
    r->ptr = src + size - 8;

    r->bitContainer = (uint64_t)r->ptr[0]
      | (uint64_t)r->ptr[1] << 8
      | (uint64_t)r->ptr[2] << 16
      | (uint64_t)r->ptr[3] << 24
      | (uint64_t)r->ptr[4] << 32
      | (uint64_t)r->ptr[5] << 40
      | (uint64_t)r->ptr[6] << 48
      | (uint64_t)r->ptr[7] << 56;

    uint8_t lastByte = src[size - 1];
    if (lastByte == 0) return false; // invalid: no sentinel bit
    unsigned bitsConsumedFromLastByte = 0;
    uint8_t tmp = lastByte;
    while (!(tmp & 0x80)) { tmp <<= 1; bitsConsumedFromLastByte++; }
    r->bitsConsumed = bitsConsumedFromLastByte;
    r->bitContainer <<= bitsConsumedFromLastByte;
  }
  else
  {
    // size < 8: reference BIT_initDStream never moves ptr backward here.
    r->ptr = src;

    r->bitContainer = 0;
    for (size_t k = 0; k < size; k++)
      r->bitContainer |= (uint64_t)src[k] << (k * 8);
    r->bitContainer <<= (8 - size) * 8;

    uint8_t lastByte = src[size - 1];
    if (lastByte == 0) return false; // invalid: no sentinel bit
    unsigned bitsConsumedFromLastByte = 0;
    uint8_t tmp = lastByte;
    while (!(tmp & 0x80)) { tmp <<= 1; bitsConsumedFromLastByte++; }

    // FIX: must include the sentinel bits consumed within the last byte,
    // not just the padding from the missing (8-size) bytes.
    r->bitsConsumed = bitsConsumedFromLastByte + (unsigned)(8 - size) * 8;
  }

  return true;
}
// Refill the bit container (matches BIT_reloadDStream)
static bool rbr_refill(RevBitReader* r)
{
  if (r->bitsConsumed < 64) return false; // No reload needed
  if (r->ptr <= r->start) return true;   // Overflow
  r->ptr -= 8;
  r->bitContainer = (uint64_t)r->ptr[0]
    | (uint64_t)r->ptr[1] << 8
    | (uint64_t)r->ptr[2] << 16
    | (uint64_t)r->ptr[3] << 24
    | (uint64_t)r->ptr[4] << 32
    | (uint64_t)r->ptr[5] << 40
    | (uint64_t)r->ptr[6] << 48
    | (uint64_t)r->ptr[7] << 56;
  r->bitsConsumed = 0;
  return false; // No overflow
}

// Peek `n` bits from the bitstream (matches BIT_lookBitsFast)
static inline uint32_t rbr_peek(RevBitReader* r, int n)
{
  if (n == 0) return 0;
  return (uint32_t)(r->bitContainer >> (64 - n));
}

// Consume `n` bits from the bitstream (matches BIT_skipBits)
static inline void rbr_consume(RevBitReader* r, int n)
{
  r->bitsConsumed += (unsigned)n;
  r->bitContainer <<= n;
}

// Read `n` bits from the bitstream (peek + consume)
static inline uint32_t rbr_read(RevBitReader* r, int n)
{
  uint32_t v = rbr_peek(r, n);
  rbr_consume(r, n);
  return v;
}

// ========== FSE decode table build ==========

#define LL_DEFAULTLOG  6
#define ML_DEFAULTLOG  6
#define OF_DEFAULTLOG  5

static const int16_t LL_defaultDist[36] = {
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
   -1,-1,-1,-1
};
static const int16_t ML_defaultDist[53] = {
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,-1,-1,
   -1,-1,-1,-1,-1
};
static const int16_t OF_defaultDist[29] = {
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1,-1,-1,-1,-1,-1
};

// Returns the position of the highest set bit (0 for 0, 1 for 1, etc.)
// Matches ZSTD_highbit32 from the reference zstd library
static inline int zstd_highbit32(uint32_t x)
{
  if (x == 0) return 0;
#if defined(_MSC_VER) && !defined(__clang__)
  unsigned long idx;
  if (_BitScanReverse(&idx, x)) return (int)(31 - idx);
  return 0;
#else
  return 31 - __builtin_clz(x);
#endif
}
// ========== FSE Table Construction (matches FSE_buildDTable_internal) ==========
// Matches FSE_buildDTable_internal from the reference zstd library
static ZstdResult fse_build_table(FSETable* t, const int16_t* norm, int maxSym, int tableLog)
{
  if (tableLog == 0)
  {
    // Special case: tableLog = 0 (only one state)
    t->tableLog = 0;
    t->maxSym = maxSym;
    t->cells[0].symbol = (uint8_t)maxSym;
    t->cells[0].nbBits = 0;
    t->cells[0].nextState = 0;
    return ZSTD_OK;
  }

  int tableSize = 1 << tableLog;
  t->tableLog = tableLog;
  t->maxSym = maxSym;

  // symbolNext[s] = next state for symbol s (starts at norm[s] or 1 if norm[s] == -1)
  uint16_t symbolNext[LIT_FSE_MAX_SYMBOLS + 1] = {};
  for (int s = 0; s <= maxSym; s++)
  {
    symbolNext[s] = (norm[s] == -1) ? 1 : (uint16_t)norm[s];
  }

  // Spread symbols across the table (matches reference)
  uint8_t spread[FSE_MAX_STATES] = {};
  int highThreshold = tableSize - 1;
  int step = (tableSize >> 1) + (tableSize >> 3) + 3; // Reference: FSE_TABLESTEP
  int mask = tableSize - 1;
  int position = 0;

  // First pass: place low-probability symbols (norm[s] == -1) at the end
  for (int s = 0; s <= maxSym; s++)
  {
    if (norm[s] == -1)
    {
      spread[highThreshold--] = (uint8_t)s;
    }
  }

  // Second pass: place normal symbols
  for (int s = 0; s <= maxSym; s++)
  {
    if (norm[s] == -1) continue; // Already placed
    for (int i = 0; i < norm[s]; i++)
    {
      spread[position] = (uint8_t)s;
      do
      {
        position = (position + step) & mask;
      } while (position > highThreshold); // Skip low-probability area
    }
  }

  // Build the FSE table (matches reference)
  for (int i = 0; i < tableSize; i++)
  {
    uint8_t sym = spread[i];
    int x = symbolNext[sym]++;
    int nbBits = tableLog - zstd_highbit32(x);
    int nextState = (x << nbBits) - tableSize; // Reference: newState = (nextState << nbBits) - tableSize
    t->cells[i].symbol = sym;
    t->cells[i].nbBits = (uint8_t)nbBits;
    t->cells[i].nextState = (uint16_t)nextState;
  }

  return ZSTD_OK;
}

// Matches FSE_readNCount from the reference zstd library
static ZstdResult fse_read_norm_maxlog(ZstdBitReader* r, int16_t* norm, int* outMaxSym, int* outTableLog, int maxLog)
{
  if (r->srcLen - r->pos < 2) return ZSTD_ERR_CORRUPT;

  const uint8_t* ip = r->src + r->pos;
  uint32_t bitStream = ip[0] | ((uint32_t)ip[1] << 8);
  ip += 2;

  // Read tableLog (4 bits) and check bounds
  int tableLog = (bitStream & 0xF) + 5; // tableLog = (bitStream & 0xF) + FSE_MIN_TABLELOG (5)
  if (tableLog > maxLog || tableLog < 5) return ZSTD_ERR_CORRUPT;
  *outTableLog = tableLog;

  bitStream >>= 4;
  int bitCount = 12; // We've consumed 4 bits for tableLog and 4 bits for the header

  int tableSize = 1 << tableLog;
  int remaining = tableSize + 1; // Total counts to distribute
  int threshold = tableSize;     // Current threshold for bit count
  int nbBits = tableLog + 1;      // Initial number of bits to read
  int sym = 0;                    // Current symbol
  bool previous0 = false;        // Was the previous count 0?

  while (remaining > 1 && sym <= 255)
  {
    // Refill bitStream if needed
    if (bitCount < 16 && ip < r->src + r->srcLen)
    {
      bitStream |= (uint32_t)(*ip++) << bitCount;
      bitCount += 8;
      if (bitCount < 16 && ip < r->src + r->srcLen)
      {
        bitStream |= (uint32_t)(*ip++) << bitCount;
        bitCount += 8;
      }
    }

    if (previous0)
    {
      // Handle repeat counts for 0
      uint32_t rep = bitStream & 3;
      bitStream >>= 2;
      bitCount -= 2;
      while (rep == 3)
      {
        sym += 3;
        if (sym > 255) return ZSTD_ERR_CORRUPT;
        if (bitCount < 16 && ip < r->src + r->srcLen)
        {
          bitStream |= (uint32_t)(*ip++) << bitCount;
          bitCount += 8;
          if (bitCount < 16 && ip < r->src + r->srcLen)
          {
            bitStream |= (uint32_t)(*ip++) << bitCount;
            bitCount += 8;
          }
        }
        rep = bitStream & 3;
        bitStream >>= 2;
        bitCount -= 2;
      }
      sym += rep;
      previous0 = false;
      continue;
    }

    // Adjust threshold and nbBits
    while (threshold > remaining)
    {
      nbBits--;
      threshold >>= 1;
    }

    // Compute max value for the current bit count
    int maxv = (2 * threshold - 1) - remaining;
    uint32_t low = bitStream & ((1U << (nbBits - 1)) - 1);
    uint32_t val;

    if (low < (uint32_t)maxv)
    {
      // Small value: use (nbBits - 1) bits
      val = low;
      bitStream >>= (nbBits - 1);
      bitCount -= (nbBits - 1);
    }
    else
    {
      // Large value: use nbBits bits
      uint32_t full = bitStream & ((1U << nbBits) - 1);
      if (full >= (uint32_t)threshold) full -= (uint32_t)maxv;
      val = full;
      bitStream >>= nbBits;
      bitCount -= nbBits;
    }

    // Store the count (val - 1)
    int count = (int)val - 1;
    if (sym > 255) return ZSTD_ERR_CORRUPT;
    norm[sym] = (int16_t)count;

    // Update state
    if (count == 0) previous0 = true;
    remaining -= (count < 0) ? -count : count;
    if (remaining < 0) return ZSTD_ERR_CORRUPT;
    sym++;
  }

  if (remaining != 1) return ZSTD_ERR_CORRUPT;
  *outMaxSym = sym - 1;

  // Update the ZstdBitReader position
  ip -= (bitCount >> 3); // Step back by the number of bytes consumed
  r->pos = (size_t)(ip - r->src);

  return ZSTD_OK;
}

static ZstdResult fse_read_norm_huf(ZstdBitReader* r, int16_t* norm, int* outMaxSym, int* outTableLog)
{
  if (r->srcLen - r->pos < 1) return ZSTD_ERR_CORRUPT;
  return fse_read_norm_maxlog(r, norm, outMaxSym, outTableLog, 6);
}

static ZstdResult fse_read_norm_ll(ZstdBitReader* r, int16_t* norm, int* outMaxSym, int* outTableLog)
{
  return fse_read_norm_maxlog(r, norm, outMaxSym, outTableLog, 9);
}
static ZstdResult fse_read_norm_of(ZstdBitReader* r, int16_t* norm, int* outMaxSym, int* outTableLog)
{
  return fse_read_norm_maxlog(r, norm, outMaxSym, outTableLog, 8);
}
static ZstdResult fse_read_norm_ml(ZstdBitReader* r, int16_t* norm, int* outMaxSym, int* outTableLog)
{
  return fse_read_norm_maxlog(r, norm, outMaxSym, outTableLog, 9);
}

#define HUF_MAX_SYMBOLS  256
#define HUF_MAX_TABLELOG 12
#define HUF_TABLE_SIZE   (1 << HUF_MAX_TABLELOG)

struct HufEntryX1
{
  uint8_t nbBits;
  uint8_t symbol;
};

struct HufTableX1
{
  HufEntryX1 cells[1 << HUF_MAX_TABLELOG];
  int tableLog;
  int maxSym;
};

static ZstdResult huf_build_table(HufTableX1* ht, const uint8_t* weights, int numSyms)
{
  if (numSyms <= 0 || numSyms > HUF_MAX_SYMBOLS)
  {
    zdbg("huf_build_table: bad numSyms");
    return ZSTD_ERR_CORRUPT;
  }

  // Find max bit-length (tableLog)
  uint8_t maxBits = 0;
  for (int i = 0; i < numSyms; i++)
  {
    if (weights[i] > maxBits)
      maxBits = weights[i];
  }

  if (maxBits == 0)
  {
    // Special case: all weights are zero (RLE)
    ht->tableLog = 0;
    ht->maxSym = 0;
    ht->cells[0].symbol = 0;
    ht->cells[0].nbBits = 0;
    return ZSTD_OK;
  }

  if (maxBits > HUF_MAX_TABLELOG)
  {
    zdbg("huf_build_table: invalid maxBits");
    return ZSTD_ERR_CORRUPT;
  }

  int tableLog = maxBits;
  uint32_t tableSize = 1u << tableLog;

  // Count how many symbols have each weight
  uint32_t rankVal[HUF_MAX_TABLELOG + 1] = { 0 };
  for (int i = 0; i < numSyms; i++)
  {
    uint8_t w = weights[i];
    if (w > 0)
      rankVal[w]++;
  }

  // Compute rankStart: starting index for each weight
  uint32_t rankStart[HUF_MAX_TABLELOG + 1] = { 0 };
  uint32_t next = 0;
  for (int w = 1; w <= tableLog; w++)
  {
    rankStart[w] = next;
    next += rankVal[w] << (tableLog - w);
  }

  // Fill the Huffman table
  ht->tableLog = tableLog;
  ht->maxSym = numSyms - 1;

  // Initialize all entries to symbol 0 (for safety)
  for (uint32_t i = 0; i < tableSize; i++)
  {
    ht->cells[i].symbol = 0;
    ht->cells[i].nbBits = 0;
  }

  // Fill entries for each symbol
  for (int s = 0; s < numSyms; s++)
  {
    uint8_t w = weights[s];
    if (w == 0) continue;

    uint32_t len = 1u << (tableLog - w);
    uint32_t base = rankStart[w];

    // REPLACE WITH:
    uint8_t nbBits = (uint8_t)(tableLog + 1 - w);
    for (uint32_t i = 0; i < len; i++)
    {
      ht->cells[base + i].symbol = (uint8_t)s;
      ht->cells[base + i].nbBits = nbBits;
    }
    rankStart[w] += len;
  }

  return ZSTD_OK;
}

// ---------------------------------------------------------------------------
// BIT_reloadDStream equivalent for the weight FSE decoder.
//
// The reference FSE_decompress_usingDTable_generic reloads by moving ptr
// backward by (bitsConsumed >> 3) bytes and masking bitsConsumed &= 7,
// then reloads bitContainer from ptr[0..7].
//
// Returns true when BIT_DStream_overflow, i.e. ptr would go before start.
// Crucially the reference emits the symbol BEFORE checking for overflow,
// and the overflow check happens at the reload site, not the emit site.
// ---------------------------------------------------------------------------
static inline bool rbr_reload_or_overflow(RevBitReader* r)
{
  // how many bytes to step back
  unsigned byteStep = r->bitsConsumed >> 3;
  r->bitsConsumed &= 7;

  if (r->ptr < r->start + byteStep)
  {
    // overflow: clamp and signal
    r->ptr = r->start;
    r->bitContainer = 0;
    return true;
  }

  r->ptr -= byteStep;
  // Safe 8-byte load: if ptr is within 8 bytes of start, read only valid bytes
  if (r->ptr >= r->start + 8)
  {
    r->bitContainer = (uint64_t)r->ptr[0]
      | (uint64_t)r->ptr[1] << 8
      | (uint64_t)r->ptr[2] << 16
      | (uint64_t)r->ptr[3] << 24
      | (uint64_t)r->ptr[4] << 32
      | (uint64_t)r->ptr[5] << 40
      | (uint64_t)r->ptr[6] << 48
      | (uint64_t)r->ptr[7] << 56;
  }
  else
  {
    // ptr is near the start; read only as many bytes as are available
    size_t avail = (size_t)(r->limitPtr - r->ptr);
    r->bitContainer = 0;
    for (size_t k = 0; k < avail && k < 8; k++)
      r->bitContainer |= (uint64_t)r->ptr[k] << (k * 8);
  }
  return false;
}

// ========== Huffman Decoding (matches HUF_decodeSymbolX1) ==========
static inline uint8_t huf_decode(HufTableX1* ht, RevBitReader* r)
{
  if (ht->tableLog == 0) {
    return ht->cells[0].symbol;
  }

  // Reload only when we've consumed enough bits to need a refill
  if (r->bitsConsumed >= 32)
    rbr_reload_or_overflow(r);

  uint32_t idx = rbr_peek(r, ht->tableLog);
  HufEntryX1* e = &ht->cells[idx];
  rbr_consume(r, e->nbBits);
  return e->symbol;
}

// ========== Literals section ==========
enum LiteralsType
{
  LIT_RAW = 0,
  LIT_RLE = 1,
  LIT_COMPRESSED = 2,
  LIT_TREELESS = 3,
};

struct LiteralsSection
{
  uint8_t* data;
  size_t   size;
};

static void ls_free(LiteralsSection* ls)
{
  if (ls->data) { PlatformFree(ls->data); ls->data = nullptr; ls->size = 0; }
}



// ========== FSE Decoding (matches FSE_decodeSymbol) ==========
static inline uint8_t fse_weight_decode(FSETable* wt, RevBitReader* r, uint32_t& state)
{
  state &= (1U << wt->tableLog) - 1;
  FSEEntry* e = &wt->cells[state];
  uint8_t sym = e->symbol;
  uint32_t bits = rbr_peek(r, e->nbBits);
  rbr_consume(r, e->nbBits);
  state = (e->nextState + bits);
  return sym;
}

static ZstdResult decode_literals(
  const uint8_t* src, size_t srcLen, size_t* pos,
  LiteralsSection* out, HufTableX1* hufReuse)
{
  if (*pos >= srcLen)
    return ZSTD_ERR_CORRUPT;

  // --- Parse literals header ---
  uint8_t hdr = src[(*pos)++];
  int litType = hdr & 3;          // Literals type (0=RAW, 1=RLE, 2=COMPRESSED, 3=TREELESS)
  int sizeFormat = (hdr >> 2) & 3; // Size format

  size_t regeneratedSize = 0;     // Decompressed size
  size_t compressedSize = 0;      // Compressed size
  int numStreams = 1;             // Number of Huffman streams (1 or 4)

  // Parse regeneratedSize and compressedSize based on litType and sizeFormat
  if (litType == LIT_RAW || litType == LIT_RLE)
  {
    // For RAW/RLE, only regeneratedSize is stored
    switch (sizeFormat)
    {
    case 0: case 2: regeneratedSize = hdr >> 3; break;
    case 1: regeneratedSize = (hdr >> 4) | ((size_t)src[(*pos)++] << 4); break;
    case 3: regeneratedSize = (hdr >> 4) | ((size_t)src[(*pos)++] << 4) | ((size_t)src[(*pos)++] << 12); break;
    }
  }
  else
  {
    // For COMPRESSED/TREELESS, both regeneratedSize and compressedSize are stored
    switch (sizeFormat)
    {
    case 0: case 1:
    {
      uint8_t b1 = src[(*pos)++], b2 = src[(*pos)++];
      regeneratedSize = ((size_t)(hdr >> 4)) | ((size_t)(b1 & 0x3F) << 4);
      compressedSize = ((size_t)(b1 >> 6)) | ((size_t)b2 << 2);
      numStreams = (sizeFormat == 0) ? 1 : 4;
      break;
    }
    case 2:
    {
      uint8_t b1 = src[(*pos)++], b2 = src[(*pos)++], b3 = src[(*pos)++];
      regeneratedSize = ((size_t)(hdr >> 4)) | ((size_t)b1 << 4) | ((size_t)(b2 & 3) << 12);
      compressedSize = ((size_t)(b2 >> 2)) | ((size_t)b3 << 6);
      numStreams = 4;
      break;
    }
    case 3:
    {
      uint8_t b1 = src[(*pos)++], b2 = src[(*pos)++], b3 = src[(*pos)++], b4 = src[(*pos)++];
      regeneratedSize = ((size_t)(hdr >> 4)) | ((size_t)b1 << 4) | ((size_t)(b2 & 3) << 12);
      compressedSize = ((size_t)(b2 >> 2)) | ((size_t)b3 << 6) | ((size_t)b4 << 14);
      numStreams = 4;
      break;
    }
    }
  }

  zdbg("literals header parsed");
  zdbg_num("litType", (long long)litType);
  zdbg_num("sizeFormat", (long long)sizeFormat);
  zdbg_num("regeneratedSize", (long long)regeneratedSize);
  zdbg_num("compressedSize", (long long)compressedSize);
  zdbg_num("numStreams", (long long)numStreams);

  // Allocate output buffer
  out->data = (uint8_t*)PlatformAlloc(regeneratedSize + 1);
  if (!out->data)
    return ZSTD_ERR_NOMEM;
  out->size = regeneratedSize;

  // --- Handle RAW literals ---
  if (litType == LIT_RAW)
  {
    if (*pos + regeneratedSize > srcLen)
    {
      PlatformFree(out->data);
      out->data = nullptr;
      return ZSTD_ERR_CORRUPT;
    }
    MemCopy(out->data, src + *pos, regeneratedSize);
    *pos += regeneratedSize;
    return ZSTD_OK;
  }

  // --- Handle RLE literals ---
  if (litType == LIT_RLE)
  {
    if (*pos >= srcLen)
    {
      PlatformFree(out->data);
      out->data = nullptr;
      return ZSTD_ERR_CORRUPT;
    }
    uint8_t v = src[(*pos)++];
    for (size_t i = 0; i < regeneratedSize; i++)
      out->data[i] = v;
    return ZSTD_OK;
  }

  // --- Handle COMPRESSED/TREELESS literals ---
  size_t cmpStart = *pos;
  HufTableX1 localHuf;
  HufTableX1* ht = nullptr;

  if (litType == LIT_COMPRESSED)
  {
    // --- Parse Huffman header ---
    if (*pos >= srcLen)
    {
      PlatformFree(out->data);
      out->data = nullptr;
      return ZSTD_ERR_CORRUPT;
    }
    uint8_t hufHdr = src[(*pos)++];
    zdbg_num("hufHdr", (long long)hufHdr);

    if (hufHdr < 128)
    {
      // --- FSE-compressed Huffman weights ---
      size_t fseCompressedSize = hufHdr;
      if (*pos + fseCompressedSize > srcLen)
      {
        zdbg("huf: fseCompressedSize exceeds srcLen");
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      zdbg_num("huf.fseCompressedSize", (long long)fseCompressedSize);

      // Initialize ZstdBitReader for FSE-compressed weights
      ZstdBitReader wbr;
      br_init(&wbr, src + *pos, fseCompressedSize);

      // Read normalized counters for Huffman weights
      int16_t norm[HUF_MAX_SYMBOLS + 1] = {};
      int maxSym = 0, tlog = 0;
      ZstdResult r = fse_read_norm_huf(&wbr, norm, &maxSym, &tlog);
      if (r != ZSTD_OK)
      {
        zdbg("huf: fse_read_norm_huf failed");
        PlatformFree(out->data);
        out->data = nullptr;
        return r;
      }

      zdbg_num("huf.maxSym", (long long)maxSym);
      zdbg_num("huf.tableLog", (long long)tlog);

      // Build FSE table for Huffman weights
      FSETable wt;
      memSet(&wt, 0, sizeof(wt));
      r = fse_build_table(&wt, norm, maxSym, tlog);
      if (r != ZSTD_OK)
      {
        zdbg("huf: fse_build_table failed");
        PlatformFree(out->data);
        out->data = nullptr;
        return r;
      }

      // Check FSE header bounds
      size_t fseHdrBytes = wbr.pos;
      if (fseHdrBytes > fseCompressedSize)
      {
        zdbg("huf: fseHdrBytes exceeds fseCompressedSize");
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      // Extract the FSE-compressed weight bitstream
      size_t wBitStart = *pos + fseHdrBytes;
      size_t wBitLen = fseCompressedSize - fseHdrBytes;
      zdbg_num("huf.wBitLen", (long long)wBitLen);

      if (wBitLen == 0)
      {
        zdbg("huf: empty weight bitstream");
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      // Allocate buffer for weight bitstream (pad to 8 bytes for safety)
      size_t wBitAlloc = (wBitLen < 8) ? 8 : wBitLen;
      uint8_t* wBitBuf = (uint8_t*)PlatformAlloc(wBitAlloc);
      if (!wBitBuf)
      {
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_NOMEM;
      }
      if (wBitAlloc > wBitLen)
        memSet(wBitBuf, 0, wBitAlloc);
      MemCopy(wBitBuf, src + wBitStart, wBitLen);

      // Initialize RevBitReader for weight bitstream
      RevBitReader wrbr;
      if (!rbr_init(&wrbr, wBitBuf, wBitLen))
      {
        zdbg("huf: rbr_init failed on weight bitstream");
        PlatformFree(wBitBuf);
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      // Check if there are enough bits for initial FSE states
      if ((uint64_t)wt.tableLog * 2 > (uint64_t)(wBitLen * 8 - wrbr.bitsConsumed))
      {
        zdbg("huf: not enough bits for initial FSE states");
        PlatformFree(wBitBuf);
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      uint32_t s1 = rbr_read(&wrbr, wt.tableLog);
      uint32_t s2 = rbr_read(&wrbr, wt.tableLog);
      zdbg_num("huf.s1_init", (long long)s1);
      zdbg_num("huf.s2_init", (long long)s2);

      // Decode Huffman weights using FSE
      uint8_t weights[HUF_MAX_SYMBOLS] = {};
      int wi = 0;

      while (wi < HUF_MAX_SYMBOLS)
      {
        if (rbr_reload_or_overflow(&wrbr)) break; // overflow: stop BEFORE decoding a new batch

        weights[wi++] = fse_weight_decode(&wt, &wrbr, s1);
        if (wi >= HUF_MAX_SYMBOLS) break;
        weights[wi++] = fse_weight_decode(&wt, &wrbr, s2);
        if (wi >= HUF_MAX_SYMBOLS) break;
        weights[wi++] = fse_weight_decode(&wt, &wrbr, s1);
        if (wi >= HUF_MAX_SYMBOLS) break;
        weights[wi++] = fse_weight_decode(&wt, &wrbr, s2);
      }

      // Clean up weight bitstream buffer
      PlatformFree(wBitBuf);

      // --- Normalize Huffman weights ---
      uint32_t weightSum = 0;
      for (int i = 0; i < wi; i++)
      {
        if (weights[i] > 0)
          weightSum += 1u << (weights[i] - 1);
      }

      zdbg_num("huf.numWeights_raw", (long long)wi);
      zdbg_num("huf.weightSum_raw", (long long)weightSum);

      if (weightSum == 0)
      {
        zdbg("huf: weightSum is zero");
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }

      // Find the smallest power of 2 >= weightSum
      uint32_t target = 1;
      while (target <= weightSum)
        target <<= 1;
      uint32_t rest = target - weightSum;

      zdbg_num("huf.rest", (long long)rest);


      uint8_t lastWeight = 0;
      if (rest > 0)
      {
        uint32_t tmp = rest;
        while (tmp > 1)
        {
          tmp >>= 1;
          lastWeight++;
        }
        lastWeight++;
      }

      // Add lastWeight to the weights array
      if (wi < HUF_MAX_SYMBOLS)
        weights[wi++] = lastWeight;

      int numWeights = wi;
      zdbg_num("huf.numWeights", (long long)numWeights);
      zdbg_num("huf.lastWeight", (long long)lastWeight);

      if (numWeights <= 0)
      {
        zdbg("huf: decoded zero weights");
        PlatformFree(out->data);
        out->data = nullptr;
        return ZSTD_ERR_CORRUPT;
      }


      // Build Huffman table
      ZstdResult hr = huf_build_table(&localHuf, weights, numWeights);
      if (hr != ZSTD_OK)
      {
        zdbg("huf: huf_build_table failed");
        zdbg_num("resultCode", (long long)hr);
        PlatformFree(out->data);
        out->data = nullptr;
        return hr;
      }

      ht = &localHuf;
      if (hufReuse)
        *hufReuse = localHuf;

      // Update position to the end of the FSE-compressed weights
      *pos = cmpStart + 1 + fseCompressedSize;
    }
    else
    {
      // --- Raw Huffman weights (hufHdr >= 128) ---
      int rawBytes = hufHdr - 127;
      uint8_t weights[HUF_MAX_SYMBOLS] = {};
      int wi = 0;

      // Read raw weights (4 bits per weight, 2 weights per byte)
      for (int i = 0; i < rawBytes && *pos < srcLen; i++)
      {
        uint8_t b = src[(*pos)++];
        if (wi < HUF_MAX_SYMBOLS)
          weights[wi++] = b >> 4;
        if (wi < HUF_MAX_SYMBOLS)
          weights[wi++] = b & 0xF;
      }


      // Build Huffman table
      ZstdResult hr = huf_build_table(&localHuf, weights, wi);
      if (hr != ZSTD_OK)
      {
        PlatformFree(out->data);
        out->data = nullptr;
        return hr;
      }
      ht = &localHuf;
      if (hufReuse)
        *hufReuse = localHuf;
    }
  }
  else
  {
    // --- Treeless literals (reuse previous Huffman table) ---
    if (!hufReuse)
    {
      PlatformFree(out->data);
      out->data = nullptr;
      return ZSTD_ERR_CORRUPT;
    }
    ht = hufReuse;
  }

  // --- Decode Huffman-encoded literals ---
  size_t litBitStart = *pos;
  size_t litBitEnd = cmpStart + compressedSize;

  // Validate bounds
  if (litBitEnd < litBitStart || litBitEnd > srcLen)
  {
    zdbg("literals: bad litBitStart/litBitEnd bounds");
    zdbg_num("litBitStart", (long long)litBitStart);
    zdbg_num("litBitEnd", (long long)litBitEnd);
    zdbg_num("srcLen", (long long)srcLen);
    PlatformFree(out->data);
    out->data = nullptr;
    return ZSTD_ERR_CORRUPT;
  }

  size_t litBitLen = litBitEnd - litBitStart;
  const uint8_t* litBitSrc = src + litBitStart;
  zdbg_num("litBitLen", (long long)litBitLen);

  if (numStreams == 1)
  {
    // --- Single-stream Huffman decoding ---
    RevBitReader rbr;
    if (!rbr_init(&rbr, litBitSrc, litBitLen))
    {
      PlatformFree(out->data);
      out->data = nullptr;
      return ZSTD_ERR_CORRUPT;
    }

    for (size_t o = 0; o < regeneratedSize; o++)
      out->data[o] = huf_decode(ht, &rbr);

    *pos = litBitEnd;
    return ZSTD_OK;
  }

  // --- 4-stream Huffman decoding ---
  if (litBitLen < 6)
  {
    PlatformFree(out->data);
    out->data = nullptr;
    return ZSTD_ERR_CORRUPT;
  }

  // Read jump table (first 6 bytes)
  size_t jt1 = (size_t)litBitSrc[0] | ((size_t)litBitSrc[1] << 8);
  size_t jt2 = (size_t)litBitSrc[2] | ((size_t)litBitSrc[3] << 8);
  size_t jt3 = (size_t)litBitSrc[4] | ((size_t)litBitSrc[5] << 8);
  size_t jt4 = litBitLen - (jt1 + jt2 + jt3 + 6);

  // Validate jump table
  if (jt1 + jt2 + jt3 + 6 > litBitLen)
  {
    PlatformFree(out->data);
    out->data = nullptr;
    return ZSTD_ERR_CORRUPT;
  }

  // Split input into 4 streams
  const uint8_t* s1src = litBitSrc + 6;
  const uint8_t* s2src = s1src + jt1;
  const uint8_t* s3src = s2src + jt2;
  const uint8_t* s4src = s3src + jt3;

  // Split output into 4 segments
  size_t sz = regeneratedSize / 4;
  size_t rem = regeneratedSize % 4;
  size_t sz0 = sz + (rem > 0 ? 1 : 0);
  size_t sz1 = sz + (rem > 1 ? 1 : 0);
  size_t sz2 = sz + (rem > 2 ? 1 : 0);
  size_t sz3 = sz;

  // Initialize 4 bitstream readers
  RevBitReader rbr1, rbr2, rbr3, rbr4;
  if (!rbr_init(&rbr1, s1src, jt1) ||
    !rbr_init(&rbr2, s2src, jt2) ||
    !rbr_init(&rbr3, s3src, jt3) ||
    !rbr_init(&rbr4, s4src, jt4))
  {
    PlatformFree(out->data);
    out->data = nullptr;
    return ZSTD_ERR_CORRUPT;
  }

  // Decode each stream sequentially
  for (size_t i = 0; i < sz0; i++)
    out->data[i] = huf_decode(ht, &rbr1);
  for (size_t i = 0; i < sz1; i++)
    out->data[sz0 + i] = huf_decode(ht, &rbr2);
  for (size_t i = 0; i < sz2; i++)
    out->data[sz0 + sz1 + i] = huf_decode(ht, &rbr3);
  for (size_t i = 0; i < sz3; i++)
    out->data[sz0 + sz1 + sz2 + i] = huf_decode(ht, &rbr4);

  *pos = litBitEnd;
  return ZSTD_OK;
}

// ========== Sequences section ==========
static const uint8_t LL_extraBits[36] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,1,1,1,2,2,3,3,4,6,7,8,9,10,11,12,13,14,15,16
};
static const uint32_t LL_base[36] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,18,20,22,24,28,32,40,48,64,128,256,512,1024,2048,4096,
    8192,16384,32768,65536
};
static const uint8_t ML_extraBits[53] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,1,1,1,2,2,3,3,4,4,5,7,8,9,10,11,12,13,14,15,16
};
static const uint32_t ML_base[53] = {
    3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,
    19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,
    35,37,39,41,43,47,51,59,67,83,99,131,259,515,
    1027,2051,4099,8195,16387,32771,65539
};
static const uint8_t OF_extraBits[32] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
};
static const uint32_t OF_base[32] = {
    0,1,3,7,15,31,63,127,255,511,1023,2047,4095,8191,16383,32767,
    65535,131071,262143,524287,1048575,2097151,4194303,8388607,
    16777215,33554431,67108863,134217727,268435455,536870911,
    1073741823,2147483647
};

struct Sequence
{
  uint32_t litLen;
  uint32_t matchLen;
  uint32_t offset;
};

static ZstdResult decode_sequences(const uint8_t* src, size_t srcLen, size_t* pos,
  Sequence* seqs, size_t* numSeqs,
  FSETable* llTable, FSETable* mlTable, FSETable* ofTable)
{
  if (*pos >= srcLen) return ZSTD_ERR_CORRUPT;

  size_t nb = 0;
  uint8_t b0 = src[(*pos)++];
  if (b0 == 0) { *numSeqs = 0; return ZSTD_OK; }
  if (b0 < 128)
    nb = b0;
  else if (b0 < 255)
    nb = ((size_t)(b0 - 128) << 8) + src[(*pos)++];
  else {
    nb = (size_t)src[*pos] + ((size_t)src[*pos + 1] << 8) + 0x7F00;
    *pos += 2;
  }

  if (*pos >= srcLen) return ZSTD_ERR_CORRUPT;
  uint8_t compMode = src[(*pos)++];
  int llMode = (compMode >> 6) & 3;
  int ofMode = (compMode >> 4) & 3;
  int mlMode = (compMode >> 2) & 3;

  zdbg_num("seq.nb", (long long)nb);
  zdbg_num("seq.llMode", (long long)llMode);
  zdbg_num("seq.ofMode", (long long)ofMode);
  zdbg_num("seq.mlMode", (long long)mlMode);

  if (llMode == 0) { ZstdResult r = fse_build_table(llTable, LL_defaultDist, 35, LL_DEFAULTLOG); if (r) return r; }
  if (mlMode == 0) { ZstdResult r = fse_build_table(mlTable, ML_defaultDist, 52, ML_DEFAULTLOG); if (r) return r; }
  if (ofMode == 0) { ZstdResult r = fse_build_table(ofTable, OF_defaultDist, 28, OF_DEFAULTLOG); if (r) return r; }

  if (llMode == 1) {
    uint8_t s = src[(*pos)++];
    if (s >= LL_FSE_MAX_SYMBOLS) return ZSTD_ERR_CORRUPT;
    int16_t n[LL_FSE_MAX_SYMBOLS] = {}; n[s] = 1;
    ZstdResult r = fse_build_table(llTable, n, s, 0); if (r) return r;
  }
  if (ofMode == 1) {
    uint8_t s = src[(*pos)++];
    if (s >= OF_FSE_MAX_SYMBOLS) return ZSTD_ERR_CORRUPT;
    int16_t n[OF_FSE_MAX_SYMBOLS] = {}; n[s] = 1;
    ZstdResult r = fse_build_table(ofTable, n, s, 0); if (r) return r;
  }
  if (mlMode == 1) {
    uint8_t s = src[(*pos)++];
    if (s >= ML_FSE_MAX_SYMBOLS) return ZSTD_ERR_CORRUPT;
    int16_t n[ML_FSE_MAX_SYMBOLS] = {}; n[s] = 1;
    ZstdResult r = fse_build_table(mlTable, n, s, 0); if (r) return r;
  }

  if (llMode == 2 || ofMode == 2 || mlMode == 2)
  {
    zdbg_num("seq.fse_tables_pos_before", (long long)*pos);
    ZstdBitReader br;
    br_init(&br, src + *pos, srcLen - *pos);

    if (llMode == 2) {
      int16_t norm[LL_FSE_MAX_SYMBOLS] = {}; int ms = 0, tl = 0;
      ZstdResult r = fse_read_norm_ll(&br, norm, &ms, &tl); if (r) return r;
      r = fse_build_table(llTable, norm, ms, tl); if (r) return r;
    }
    if (ofMode == 2) {
      int16_t norm[OF_FSE_MAX_SYMBOLS] = {}; int ms = 0, tl = 0;
      ZstdResult r = fse_read_norm_of(&br, norm, &ms, &tl); if (r) return r;
      r = fse_build_table(ofTable, norm, ms, tl); if (r) return r;
    }
    if (mlMode == 2) {
      int16_t norm[ML_FSE_MAX_SYMBOLS] = {}; int ms = 0, tl = 0;
      ZstdResult r = fse_read_norm_ml(&br, norm, &ms, &tl); if (r) return r;
      r = fse_build_table(mlTable, norm, ms, tl); if (r) return r;
    }

    *pos += br.pos;
    zdbg_num("seq.fse_tables_pos_after", (long long)*pos);
  }

  zdbg_num("seq.bitstream_pos", (long long)*pos);
  zdbg_num("seq.bitstream_srcLen", (long long)srcLen);
  zdbg_num("seq.bitstream_avail", (long long)(srcLen - *pos));

  if (*pos >= srcLen) return ZSTD_ERR_CORRUPT;
  if (nb == 0) { *numSeqs = 0; return ZSTD_OK; }

  RevBitReader rbr;
  if (!rbr_init(&rbr, src + *pos, srcLen - *pos))
    return ZSTD_ERR_CORRUPT;

  uint32_t llMask = (llTable->tableLog == 0) ? 0 : ((1u << llTable->tableLog) - 1);
  uint32_t ofMask = (ofTable->tableLog == 0) ? 0 : ((1u << ofTable->tableLog) - 1);
  uint32_t mlMask = (mlTable->tableLog == 0) ? 0 : ((1u << mlTable->tableLog) - 1);

  // Read initial FSE states (do NOT reload after each read)
// Read and mask initial FSE states immediately
  uint32_t llState = (llTable->tableLog == 0) ? 0 : rbr_read(&rbr, llTable->tableLog) & llMask;
  uint32_t ofState = (ofTable->tableLog == 0) ? 0 : rbr_read(&rbr, ofTable->tableLog) & ofMask;
  uint32_t mlState = (mlTable->tableLog == 0) ? 0 : rbr_read(&rbr, mlTable->tableLog) & mlMask;

  // Reload only once after reading all initial states
  rbr_reload_or_overflow(&rbr);

  zdbg_num("seq.llState_init", (long long)llState);
  zdbg_num("seq.ofState_init", (long long)ofState);
  zdbg_num("seq.mlState_init", (long long)mlState);

  for (size_t i = 0; i < nb; i++)
  {
    if (llTable->tableLog && llState >= (uint32_t)(1u << llTable->tableLog)) return ZSTD_ERR_CORRUPT;
    if (ofTable->tableLog && ofState >= (uint32_t)(1u << ofTable->tableLog)) return ZSTD_ERR_CORRUPT;
    if (mlTable->tableLog && mlState >= (uint32_t)(1u << mlTable->tableLog)) return ZSTD_ERR_CORRUPT;

    FSEEntry* ofE = &ofTable->cells[ofState];
    FSEEntry* mlE = &mlTable->cells[mlState];
    FSEEntry* llE = &llTable->cells[llState];

    uint32_t ofSym = ofE->symbol;
    uint32_t mlSym = mlE->symbol;
    uint32_t llSym = llE->symbol;

    uint32_t ofVal = OF_base[ofSym] + rbr_read(&rbr, OF_extraBits[ofSym]);
    uint32_t mlVal = ML_base[mlSym] + rbr_read(&rbr, ML_extraBits[mlSym]);
    uint32_t llVal = LL_base[llSym] + rbr_read(&rbr, LL_extraBits[llSym]);

    rbr_reload_or_overflow(&rbr);

    if (i + 1 < nb) {
      if (llTable->tableLog)
        llState = (llE->nextState + rbr_read(&rbr, llE->nbBits)) & llMask;
      if (mlTable->tableLog)
        mlState = (mlE->nextState + rbr_read(&rbr, mlE->nbBits)) & mlMask;
      if (ofTable->tableLog)
        ofState = (ofE->nextState + rbr_read(&rbr, ofE->nbBits)) & ofMask;
    }

    seqs[i].litLen = llVal;
    seqs[i].matchLen = mlVal;
    seqs[i].offset = ofVal;
  }

  *numSeqs = nb;
  return ZSTD_OK;
}


static ZstdResult execute_sequences(const Sequence* seqs, size_t numSeqs,
  const uint8_t* lits, size_t litsSize,
  uint8_t* dst, size_t dstCap, size_t dstBase, size_t* outSize,
  uint32_t* repOffsets,
  const uint8_t* prefix = nullptr, size_t prefixSize = 0)
{
  size_t litPos = 0;
  size_t dstPos = dstBase;

  for (size_t i = 0; i < numSeqs; i++)
  {
    const Sequence* s = &seqs[i];

    // --- copy literals ---
    if (litPos + s->litLen > litsSize) {
      zdbg("execute: litLen exceeds litsSize");
      zdbg_num("i", (long long)i);
      zdbg_num("litPos", (long long)litPos);
      zdbg_num("s.litLen", (long long)s->litLen);
      zdbg_num("litsSize", (long long)litsSize);
      return ZSTD_ERR_CORRUPT;
    }
    if (dstPos + s->litLen > dstCap) {
      zdbg("execute: litLen exceeds dstCap");
      zdbg_num("i", (long long)i);
      zdbg_num("dstPos", (long long)dstPos);
      zdbg_num("s.litLen", (long long)s->litLen);
      zdbg_num("dstCap", (long long)dstCap);
      return ZSTD_ERR_OUTPUT_TOO_SMALL;
    }
    MemCopy(dst + dstPos, lits + litPos, s->litLen);
    dstPos += s->litLen;
    litPos += s->litLen;

    if (s->matchLen == 0 && s->offset == 0) continue;

    uint32_t rawOff = s->offset;   // 0-indexed: rawOff == spec's offset_value - 1
    uint32_t off;
    uint32_t effOff = rawOff;

    if (s->litLen == 0)
      effOff += 1; // spec: offset_value bumped by 1 when litLength == 0

    if (effOff >= 3)
    {
      if (rawOff >= 3)
      {
        // genuine non-repeat offset: real offset = offset_value - 3
        off = rawOff - 2;
      }
      else
      {
        // litLen==0 bump pushed this into the "Repeated_Offset1 - 1" case
        off = repOffsets[0] - 1;
        if (off == 0) off = 1; // corruption guard, matches reference behavior
      }
      repOffsets[2] = repOffsets[1];
      repOffsets[1] = repOffsets[0];
      repOffsets[0] = off;
    }
    else
    {
      switch (effOff)
      {
      case 0:
        off = repOffsets[0];
        break;
      case 1:
        off = repOffsets[1];
        repOffsets[1] = repOffsets[0];
        repOffsets[0] = off;
        break;
      default: // effOff == 2
        off = repOffsets[2];
        repOffsets[2] = repOffsets[1];
        repOffsets[1] = repOffsets[0];
        repOffsets[0] = off;
        break;
      }
    }

    // --- validate match copy ---
    uint32_t mlen = s->matchLen;

    if (dstPos + mlen > dstCap) {
      zdbg("execute: matchLen exceeds dstCap");
      zdbg_num("i", (long long)i);
      zdbg_num("dstPos", (long long)dstPos);
      zdbg_num("mlen", (long long)mlen);
      zdbg_num("dstCap", (long long)dstCap);
      return ZSTD_ERR_OUTPUT_TOO_SMALL;
    }

    // Total available history = prefix bytes + bytes written to dst so far.
    size_t totalHistory = prefixSize + (dstPos - dstBase);
    if (off == 0 || off > totalHistory) {
      zdbg("execute: off totalHistory");
      zdbg_num("i", (long long)i);
      zdbg_num("dstPos", (long long)dstPos);
      zdbg_num("dstBase", (long long)dstBase);
      zdbg_num("off", (long long)off);
      zdbg_num("totalHistory", (long long)totalHistory);
      return ZSTD_ERR_CORRUPT;
    }

    for (uint32_t j = 0; j < mlen; j++)
    {
      size_t writeAbs = prefixSize + (dstPos - dstBase) + j;
      size_t readAbs = writeAbs - (size_t)off;

      uint8_t byte;
      if (readAbs < prefixSize) {
        byte = prefix[readAbs];
      }
      else {
        byte = dst[(readAbs - prefixSize) + dstBase];
      }
      dst[dstPos + j] = byte;
    }
    dstPos += mlen;
  }

  size_t trailing = litsSize - litPos;
  if (dstPos + trailing > dstCap) {
    zdbg("execute: trailing literals exceed dstCap");
    zdbg_num("dstPos", (long long)dstPos);
    zdbg_num("trailing", (long long)trailing);
    zdbg_num("dstCap", (long long)dstCap);
    return ZSTD_ERR_OUTPUT_TOO_SMALL;
  }
  MemCopy(dst + dstPos, lits + litPos, trailing);
  dstPos += trailing;

  *outSize = dstPos - dstBase;
  return ZSTD_OK;
}

#define ZSTD_MAGIC 0xFD2FB528u

struct ZstdFrameHeader
{
  uint64_t windowSize;
  uint64_t contentSize;
  uint32_t dictID;
  bool     contentChecksum;
  bool     hasContentSize;
};

static ZstdResult parse_frame_header(ZstdBitReader* r, ZstdFrameHeader* hdr)
{
  uint32_t magic = br_read_u32_le(r);
  if (magic != ZSTD_MAGIC)
  {
    zdbg("bad magic");
    return ZSTD_ERR_MAGIC;
  }

  uint8_t fhd = br_byte(r);
  bool singleSeg = (fhd >> 5) & 1;
  bool hasChecksum = (fhd >> 2) & 1;
  int  dictIdFlag = fhd & 3;
  int  csFlag = (fhd >> 6) & 3;

  hdr->contentChecksum = hasChecksum;
  hdr->dictID = 0;
  hdr->contentSize = 0;
  hdr->hasContentSize = false;

  if (dictIdFlag == 1)      hdr->dictID = br_byte(r);
  else if (dictIdFlag == 2) hdr->dictID = br_read_le(r, 2);
  else if (dictIdFlag == 3) hdr->dictID = br_read_u32_le(r);

  if (singleSeg)
  {
    hdr->windowSize = 0;
  }
  else
  {
    uint8_t wdesc = br_byte(r);
    int mantissa = wdesc & 7;
    int exponent = wdesc >> 3;
    hdr->windowSize = ((uint64_t)(8 + mantissa)) << (exponent + 10);
  }

  if (csFlag == 0 && singleSeg)
  {
    hdr->contentSize = br_byte(r);
    hdr->hasContentSize = true;
  }
  else if (csFlag == 1)
  {
    hdr->contentSize = br_read_le(r, 2) + 256;
    hdr->hasContentSize = true;
  }
  else if (csFlag == 2)
  {
    hdr->contentSize = br_read_u32_le(r);
    hdr->hasContentSize = true;
  }
  else if (csFlag == 3)
  {
    hdr->contentSize = br_read_u64_le(r);
    hdr->hasContentSize = true;
  }

  if (singleSeg) hdr->windowSize = hdr->contentSize;
  return ZSTD_OK;
}

enum BlockType { BT_RAW = 0, BT_RLE = 1, BT_COMPRESSED = 2, BT_RESERVED = 3 };

inline ZstdResult ZstdDecode(const uint8_t* src, size_t srcLen,
  uint8_t* dst, size_t dstCap, size_t* outSize,
  const uint8_t* prefix = nullptr, size_t prefixSize = 0)
{
  if (!src || !dst || !outSize) { zdbg("PARAM fail"); return ZSTD_ERR_PARAM; }
  *outSize = 0;

  ZstdBitReader br;
  br_init(&br, src, srcLen);

  ZstdFrameHeader fhdr;
  ZstdResult res = parse_frame_header(&br, &fhdr);
  if (res != ZSTD_OK) { zdbg("frame header fail"); return res; }

  zdbg("frame header ok");
  zdbg_num("windowSize", (long long)fhdr.windowSize);
  zdbg_num("contentSize", (long long)fhdr.contentSize);
  zdbg_num("dictID", (long long)fhdr.dictID);

  uint32_t repOffsets[3] = { 1, 4, 8 };

  FSETable llTable, mlTable, ofTable;
  memSet(&llTable, 0, sizeof(llTable));
  memSet(&mlTable, 0, sizeof(mlTable));
  memSet(&ofTable, 0, sizeof(ofTable));
  HufTableX1 hufTable;
  memSet(&hufTable, 0, sizeof(hufTable));

  const size_t MAX_SEQS = 0x7F00 + 0xFFFF;
  Sequence* seqs = (Sequence*)PlatformAlloc(MAX_SEQS * sizeof(Sequence));
  if (!seqs) return ZSTD_ERR_NOMEM;

  size_t dstPos = 0;
  bool   lastBlock = false;
  int    blockIdx = 0;

  while (!lastBlock)
  {
    if (br.pos + 3 > br.srcLen)
    {
      PlatformFree(seqs);
      zdbg("truncated block header");
      return ZSTD_ERR_CORRUPT;
    }

    uint32_t blockHdr = (uint32_t)br.src[br.pos]
      | ((uint32_t)br.src[br.pos + 1] << 8)
      | ((uint32_t)br.src[br.pos + 2] << 16);
    br.pos += 3;

    lastBlock = blockHdr & 1;
    int    blockType = (blockHdr >> 1) & 3;
    size_t blockSize = blockHdr >> 3;

    zdbg(lastBlock ? "last block" : "block");
    zdbg_num("blockIdx", blockIdx);
    zdbg_num("blockType", blockType);
    zdbg_num("blockSize", (long long)blockSize);
    zdbg_num("dstPos_before", (long long)dstPos);
    blockIdx++;

    if (blockType == BT_RAW)
    {
      if (br.pos + blockSize > br.srcLen) {
        PlatformFree(seqs); zdbg("RAW block: truncated source"); return ZSTD_ERR_CORRUPT;
      }
      if (dstPos + blockSize > dstCap) {
        PlatformFree(seqs); zdbg("RAW block: exceeds dstCap"); return ZSTD_ERR_OUTPUT_TOO_SMALL;
      }
      MemCopy(dst + dstPos, br.src + br.pos, blockSize);
      dstPos += blockSize;
      br.pos += blockSize;
    }
    else if (blockType == BT_RLE)
    {
      if (br.pos + 1 > br.srcLen) {
        PlatformFree(seqs); zdbg("RLE block: truncated source"); return ZSTD_ERR_CORRUPT;
      }
      uint8_t val = br.src[br.pos++];
      if (dstPos + blockSize > dstCap) {
        PlatformFree(seqs); zdbg("RLE block: exceeds dstCap"); return ZSTD_ERR_OUTPUT_TOO_SMALL;
      }
      for (size_t i = 0; i < blockSize; i++) dst[dstPos++] = val;
    }
    else if (blockType == BT_COMPRESSED)
    {
      const uint8_t* blockStart = br.src + br.pos;
      size_t         blockSrcLen = blockSize;
      size_t         blockPos = 0;

      LiteralsSection lits;
      lits.data = nullptr; lits.size = 0;
      res = decode_literals(blockStart, blockSrcLen, &blockPos, &lits, &hufTable);
      if (res != ZSTD_OK)
      {
        ls_free(&lits);
        PlatformFree(seqs);
        zdbg("literals decode failed");
        return res;
      }
      zdbg("literals decoded");

      size_t numSeqs = MAX_SEQS;
      res = decode_sequences(blockStart, blockSrcLen, &blockPos,
        seqs, &numSeqs,
        &llTable, &mlTable, &ofTable);
      if (res != ZSTD_OK)
      {
        ls_free(&lits);
        PlatformFree(seqs);
        zdbg("sequences decode failed");
        return res;
      }
      zdbg("sequences decoded");
      zdbg_num("numSeqs", (long long)numSeqs);
      zdbg_num("litsSize", (long long)lits.size);

      size_t produced = 0;
      res = execute_sequences(seqs, numSeqs,
        lits.data, lits.size,
        dst, dstCap, dstPos, &produced,
        repOffsets,
        prefix, prefixSize);
      ls_free(&lits);
      if (res != ZSTD_OK) {
        PlatformFree(seqs);
        zdbg("execute_sequences failed");
        zdbg_num("resultCode", (long long)res);
        return res;
      }
      dstPos += produced;
      br.pos += blockSize;
    }
    else
    {
      PlatformFree(seqs);
      zdbg("reserved block type");
      return ZSTD_ERR_CORRUPT;
    }
  }

  PlatformFree(seqs);

  if (fhdr.contentChecksum && br.pos + 4 <= br.srcLen)
  {
    br.pos += 4;
    zdbg("checksum skipped");
  }

  *outSize = dstPos;
  zdbg("decode complete");
  return ZSTD_OK;
}

inline uint8_t* ZstdDecodeAlloc(const uint8_t* src, size_t srcLen, size_t* outSize,
  const uint8_t* prefix = nullptr, size_t prefixSize = 0)
{
  if (!src || !srcLen || !outSize) return nullptr;

  ZstdBitReader br;
  br_init(&br, src, srcLen);
  ZstdFrameHeader fhdr;
  if (parse_frame_header(&br, &fhdr) != ZSTD_OK) return nullptr;

  size_t cap = fhdr.hasContentSize ? (size_t)fhdr.contentSize : srcLen * 8;
  uint8_t* buf = (uint8_t*)PlatformAlloc(cap);
  if (!buf) return nullptr;

  ZstdResult r = ZstdDecode(src, srcLen, buf, cap, outSize, prefix, prefixSize);
  if (r != ZSTD_OK) { PlatformFree(buf); return nullptr; }
  return buf;
}

struct ZSTD_Decomp
{
  static uint8_t* iDecompress(const uint8_t* src, size_t srcSize, size_t* outSize,
    const uint8_t* prefix = nullptr, size_t prefixSize = 0)
  {
    *outSize = 0;
    if (!src || srcSize == 0) return nullptr;

    size_t decoded = 0;
    uint8_t* buf = ZstdDecodeAlloc(src, srcSize, &decoded, prefix, prefixSize);
    if (!buf) return nullptr;

    uint8_t* bridged = (uint8_t*)sys_alloc(decoded);
    if (!bridged) { PlatformFree(buf); return nullptr; }

    mem_copy(bridged, buf, decoded);
    PlatformFree(buf);

    *outSize = decoded;
    return bridged;
  }
};
