#ifndef BZIP2_DECODER_H
#define BZIP2_DECODER_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define BZ2_MAX_SELECTORS 18002
#define BZ2_MAX_GROUPS 6
#define BZ2_MAX_ALPHA_SIZE 258
#define BZ2_MAX_CODE_LEN 20

typedef struct {
  uint8_t* data;
  size_t length;
  size_t capacity;
} BZ2ByteVector;

static bool bz2_bytevector_push(BZ2ByteVector* vec, uint8_t byte) {
  if (vec->length >= vec->capacity) {
    size_t new_cap = vec->capacity == 0 ? 4096 : vec->capacity * 2;
    uint8_t* new_data = (uint8_t*)realloc(vec->data, new_cap);
    if (!new_data) return false;
    vec->data = new_data;
    vec->capacity = new_cap;
  }
  vec->data[vec->length++] = byte;
  return true;
}

typedef struct {
  const uint8_t* data;
  size_t size;
  size_t byte_pos;
  uint32_t bit_buffer;
  int bits_in_buffer;
  bool failed;   
} BZ2BitStream;

static uint32_t bz2_read_bit(BZ2BitStream* bs) {
  if (bs->bits_in_buffer == 0) {
    if (bs->byte_pos >= bs->size) { bs->failed = true; return 0; }
    bs->bit_buffer = bs->data[bs->byte_pos++];
    bs->bits_in_buffer = 8;
  }
  bs->bits_in_buffer--;
  return (bs->bit_buffer >> bs->bits_in_buffer) & 1u;
}

static uint32_t bz2_read_bits(BZ2BitStream* bs, int n) {
  uint32_t v = 0;
  while (n-- > 0) v = (v << 1) | bz2_read_bit(bs);
  return v;
}

typedef struct {
  int count[BZ2_MAX_CODE_LEN + 1];  /* number of codes of each length */
  int perm[BZ2_MAX_ALPHA_SIZE];     /* symbols in canonical code order */
} BZ2Huffman;

typedef struct {
  uint8_t selector[BZ2_MAX_SELECTORS];
  uint8_t len[BZ2_MAX_ALPHA_SIZE];
  BZ2Huffman huff[BZ2_MAX_GROUPS];
} BZ2Tables;

static void bz2_build_huffman(BZ2Huffman* h, const uint8_t* len, int alphaSize) {
  int pp = 0;
  memset(h->count, 0, sizeof(h->count));
  for (int l = 1; l <= BZ2_MAX_CODE_LEN; l++) {
    for (int s = 0; s < alphaSize; s++) {
      if (len[s] == l) { h->perm[pp++] = s; h->count[l]++; }
    }
  }
}

static int bz2_decode_symbol(BZ2BitStream* bs, const BZ2Huffman* h) {
  int code = 0, first = 0, index = 0;
  for (int l = 1; l <= BZ2_MAX_CODE_LEN; l++) {
    code |= (int)bz2_read_bit(bs);
    if (bs->failed) return -1;
    int count = h->count[l];
    if (code - first < count) return h->perm[index + code - first];
    index += count;
    first = (first + count) << 1;
    code <<= 1;
  }
  return -1;
}

static int bz2_decompress_block(BZ2BitStream* bs, BZ2ByteVector* output,
  BZ2Tables* t, uint32_t* tt, int maxBlock) {
  uint32_t storedCrc = bz2_read_bits(bs, 32);
  if (bz2_read_bit(bs)) return -1;  
  int origPtr = (int)bz2_read_bits(bs, 24);

  uint8_t seqToUnseq[256];
  int symTotal = 0;
  uint32_t used16 = bz2_read_bits(bs, 16);
  for (int i = 0; i < 16; i++) {
    if (!(used16 & (0x8000u >> i))) continue;
    uint32_t used = bz2_read_bits(bs, 16);
    for (int j = 0; j < 16; j++) {
      if (used & (0x8000u >> j)) seqToUnseq[symTotal++] = (uint8_t)(i * 16 + j);
    }
  }
  if (symTotal == 0) return -1;
  int alphaSize = symTotal + 2;

  int nGroups = (int)bz2_read_bits(bs, 3);
  if (nGroups < 2 || nGroups > BZ2_MAX_GROUPS) return -1;
  int nSelectors = (int)bz2_read_bits(bs, 15);
  if (nSelectors < 1) return -1;

  uint8_t pos[BZ2_MAX_GROUPS];
  for (int i = 0; i < nGroups; i++) pos[i] = (uint8_t)i;
  for (int i = 0; i < nSelectors; i++) {
    int v = 0;
    while (bz2_read_bit(bs)) {
      if (++v >= nGroups) return -1;
    }
    uint8_t tmp = pos[v];
    while (v > 0) { pos[v] = pos[v - 1]; v--; }
    pos[0] = tmp;
    if (i < BZ2_MAX_SELECTORS) t->selector[i] = tmp;
  }
  if (nSelectors > BZ2_MAX_SELECTORS) nSelectors = BZ2_MAX_SELECTORS;

  for (int g = 0; g < nGroups; g++) {
    int curr = (int)bz2_read_bits(bs, 5);
    for (int i = 0; i < alphaSize; i++) {
      while (1) {
        if (curr < 1 || curr > BZ2_MAX_CODE_LEN) return -1;
        if (!bz2_read_bit(bs)) break;
        curr += bz2_read_bit(bs) ? -1 : 1;
      }
      t->len[i] = (uint8_t)curr;
    }
    bz2_build_huffman(&t->huff[g], t->len, alphaSize);
  }
  if (bs->failed) return -1;

  uint8_t mtf[256];
  memcpy(mtf, seqToUnseq, (size_t)symTotal);
  int counts[256] = { 0 };
  int blockSize = 0, groupNo = 0, groupPos = 0;
  int run = 0, runWeight = 1;
  const BZ2Huffman* h = NULL;

  while (1) {
    if (groupPos == 0) {
      if (groupNo >= nSelectors) return -1;
      h = &t->huff[t->selector[groupNo++]];
      groupPos = 50;
    }
    groupPos--;

    int sym = bz2_decode_symbol(bs, h);
    if (sym < 0) return -1;

    if (sym <= 1) {  /* RUNA / RUNB */
      if (runWeight > maxBlock) return -1;
      run += (sym + 1) * runWeight;
      runWeight <<= 1;
      continue;
    }

    if (run > 0) {
      if (run > maxBlock - blockSize) return -1;
      uint8_t ch = mtf[0];
      counts[ch] += run;
      while (run > 0) { tt[blockSize++] = ch; run--; }
    }
    runWeight = 1;

    if (sym == alphaSize - 1) break;  /* end of block */

    int idx = sym - 1;
    uint8_t ch = mtf[idx];
    memmove(mtf + 1, mtf, (size_t)idx);
    mtf[0] = ch;
    if (blockSize >= maxBlock) return -1;
    counts[ch]++;
    tt[blockSize++] = ch;
  }
  if (origPtr >= blockSize) return -1;

  int cumul[256];
  cumul[0] = 0;
  for (int i = 1; i < 256; i++) cumul[i] = cumul[i - 1] + counts[i - 1];
  for (int i = 0; i < blockSize; i++) {
    uint8_t ch = (uint8_t)(tt[i] & 0xff);
    tt[cumul[ch]++] |= (uint32_t)i << 8;
  }

  uint32_t crcTable[256];
  for (int i = 0; i < 256; i++) {
    uint32_t c = (uint32_t)i << 24;
    for (int k = 0; k < 8; k++) c = (c & 0x80000000u) ? (c << 1) ^ 0x04c11db7u : c << 1;
    crcTable[i] = c;
  }

  uint32_t crc = 0xffffffffu;
  uint32_t p = tt[origPtr] >> 8;
  int last = -1, same = 0;
  for (int i = 0; i < blockSize; i++) {
    p = tt[p];
    uint8_t ch = (uint8_t)(p & 0xff);
    p >>= 8;

    int copies = 1;
    uint8_t out = ch;
    if (same == 4) {  /* ch is a repeat count */
      copies = ch;
      out = (uint8_t)last;
      same = 0;
    }
    else {
      same = (ch == last) ? same + 1 : 1;
      last = ch;
    }

    while (copies-- > 0) {
      if (!bz2_bytevector_push(output, out)) return -1;
      crc = (crc << 8) ^ crcTable[(crc >> 24) ^ out];
    }
  }

  return (~crc == storedCrc) ? 0 : -1;
}

static int bzip2_decompress(const uint8_t* input, size_t input_size, BZ2ByteVector* output) {
  if (input_size < 10) return -1;
  if (input[0] != 'B' || input[1] != 'Z' || input[2] != 'h') return -1;

  int level = input[3] - '0';
  if (level < 1 || level > 9) return -1;
  int maxBlock = level * 100000;

  BZ2BitStream bs = { input + 4, input_size - 4, 0, 0, 0, false };

  BZ2Tables* tables = (BZ2Tables*)malloc(sizeof(BZ2Tables));
  uint32_t* tt = (uint32_t*)malloc((size_t)maxBlock * sizeof(uint32_t));
  int result = -1;

  while (tables && tt) {
    uint32_t magic1 = bz2_read_bits(&bs, 24);
    uint32_t magic2 = bz2_read_bits(&bs, 24);
    if (bs.failed) break;
    if (magic1 == 0x177245 && magic2 == 0x385090) { result = 0; break; }  /* end of stream */
    if (magic1 != 0x314159 || magic2 != 0x265359) break;
    if (bz2_decompress_block(&bs, output, tables, tt, maxBlock) < 0) break;
  }

  free(tables);
  free(tt);
  return result;
}

#endif /* BZIP2_DECODER_H */