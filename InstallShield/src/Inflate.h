#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace inflate_impl {

	struct BitReader {
		const uint8_t* data;
		size_t size;
		size_t pos = 0;
		uint32_t buf = 0;
		int count = 0;
		bool failed = false;

		void Fill() {
			while (count <= 24 && pos < size) {
				buf |= static_cast<uint32_t>(data[pos++]) << count;
				count += 8;
			}
		}

		void Drop(int n) {
			buf >>= n;
			count -= n;
		}

		uint32_t Bits(int n) {
			if (count < n) {
				Fill();
				if (count < n) { failed = true; return 0; }
			}
			const uint32_t v = buf & ((1u << n) - 1);
			Drop(n);
			return v;
		}

		void Align() {
			pos -= count / 8;
			buf = 0;
			count = 0;
		}
	};

	struct Huffman {
		static const int FAST = 10;
		uint16_t counts[16];
		uint16_t symbols[288];
		uint16_t table[1 << FAST]; 

		bool Build(const uint8_t* lengths, int num) {
			for (int i = 0; i < 16; i++) counts[i] = 0;
			for (int i = 0; i < num; i++) counts[lengths[i]]++;
			counts[0] = 0;

			int left = 1; 
			for (int len = 1; len < 16; len++) {
				left = left * 2 - counts[len];
				if (left < 0) return false;
			}

			uint16_t next[16];
			next[1] = 0;
			for (int len = 1; len < 15; len++) next[len + 1] = next[len] + counts[len];
			for (int i = 0; i < num; i++)
				if (lengths[i]) symbols[next[lengths[i]]++] = static_cast<uint16_t>(i);

			for (int i = 0; i < (1 << FAST); i++) table[i] = 0;
			uint32_t code = 0;
			int index = 0;
			for (int len = 1; len <= FAST; len++) {
				for (int n = 0; n < counts[len]; n++, code++, index++) {
					uint32_t rev = 0; 
					for (int k = 0; k < len; k++) rev |= ((code >> k) & 1) << (len - 1 - k);
					const uint16_t entry = static_cast<uint16_t>((len << 9) | symbols[index]);
					for (uint32_t i = rev; i < (1u << FAST); i += 1u << len) table[i] = entry;
				}
				code <<= 1;
			}
			return true;
		}

		int Decode(BitReader& br) const {
			if (br.count < 15) br.Fill();
			const uint16_t entry = table[br.buf & ((1u << FAST) - 1)];
			const int fastLen = entry >> 9;
			if (entry && fastLen <= br.count) {
				br.Drop(fastLen);
				return entry & 511;
			}
			int code = 0, first = 0, index = 0;
			for (int len = 1; len < 16; len++) {
				code |= static_cast<int>(br.Bits(1));
				if (br.failed) return -1;
				const int n = counts[len];
				if (code - first < n) return symbols[index + code - first];
				index += n;
				first = (first + n) * 2;
				code *= 2;
			}
			return -1;
		}
	};

	inline bool Codes(BitReader& br, const Huffman& lit, const Huffman& dist,
		std::vector<uint8_t>& out, size_t maxOut) {
		static const uint16_t lenBase[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
		static const uint8_t lenExtra[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
		static const uint16_t distBase[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
		static const uint8_t distExtra[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };

		for (;;) {
			int sym = lit.Decode(br);
			if (sym < 0) return false;
			if (sym == 256) return true; 
			if (sym < 256) {
				if (out.size() >= maxOut) return false;
				out.push_back(static_cast<uint8_t>(sym));
				continue;
			}
			sym -= 257;
			if (sym >= 29) return false;
			const size_t len = lenBase[sym] + br.Bits(lenExtra[sym]);
			const int d = dist.Decode(br);
			if (d < 0 || d >= 30) return false;
			const size_t back = distBase[d] + br.Bits(distExtra[d]);
			if (br.failed || back > out.size() || len > maxOut - out.size()) return false;
			const size_t start = out.size() - back;
			out.resize(out.size() + len);
			uint8_t* dst = out.data() + start + back;
			const uint8_t* src = out.data() + start;
			for (size_t i = 0; i < len; i++) dst[i] = src[i]; 
		}
	}

	inline bool Stored(BitReader& br, std::vector<uint8_t>& out, size_t maxOut) {
		br.Drop(br.count & 7); 
		const uint32_t len = br.Bits(16);
		const uint32_t nlen = br.Bits(16);
		if (br.failed || (len ^ 0xFFFF) != nlen) return false;
		br.Align();
		if (len > br.size - br.pos || len > maxOut - out.size()) return false;
		out.insert(out.end(), br.data + br.pos, br.data + br.pos + len);
		br.pos += len;
		return true;
	}

	inline bool Fixed(BitReader& br, std::vector<uint8_t>& out, size_t maxOut) {
		uint8_t lengths[288];
		for (int i = 0; i < 288; i++) lengths[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
		Huffman lit, dist;
		if (!lit.Build(lengths, 288)) return false;
		for (int i = 0; i < 30; i++) lengths[i] = 5;
		if (!dist.Build(lengths, 30)) return false;
		return Codes(br, lit, dist, out, maxOut);
	}

	inline bool Dynamic(BitReader& br, std::vector<uint8_t>& out, size_t maxOut) {
		static const uint8_t order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
		const int nlit = br.Bits(5) + 257;
		const int ndist = br.Bits(5) + 1;
		const int ncode = br.Bits(4) + 4;
		if (br.failed || nlit > 286 || ndist > 30) return false;

		uint8_t lengths[316] = {};
		for (int i = 0; i < ncode; i++) lengths[order[i]] = static_cast<uint8_t>(br.Bits(3));
		Huffman codeLen;
		if (br.failed || !codeLen.Build(lengths, 19)) return false;

		const int total = nlit + ndist;
		for (int i = 0; i < total;) {
			const int sym = codeLen.Decode(br);
			if (sym < 0) return false;
			if (sym < 16) { lengths[i++] = static_cast<uint8_t>(sym); continue; }
			uint8_t value = 0;
			int repeat;
			if (sym == 16) {
				if (i == 0) return false;
				value = lengths[i - 1];
				repeat = 3 + br.Bits(2);
			}
			else if (sym == 17) repeat = 3 + br.Bits(3);
			else repeat = 11 + br.Bits(7);
			if (br.failed || repeat > total - i) return false;
			while (repeat--) lengths[i++] = value;
		}
		if (lengths[256] == 0) return false;

		Huffman lit, dist;
		if (!lit.Build(lengths, nlit) || !dist.Build(lengths + nlit, ndist)) return false;
		return Codes(br, lit, dist, out, maxOut);
	}

} // namespace inflate_impl

inline bool ZlibInflate(const uint8_t* data, size_t size, std::vector<uint8_t>& out,
	size_t maxOut = 0x7FFFFFFF) {
	using namespace inflate_impl;
	out.clear();

	if (size < 6 || (data[0] & 0x0F) != 8 || (data[0] >> 4) > 7 ||
		((data[0] << 8) | data[1]) % 31 != 0 || (data[1] & 0x20))
		return false;

	BitReader br{ data + 2, size - 2 };
	uint32_t last;
	do {
		last = br.Bits(1);
		const uint32_t type = br.Bits(2);
		if (br.failed) return false;
		bool ok = false;
		if (type == 0) ok = Stored(br, out, maxOut);
		else if (type == 1) ok = Fixed(br, out, maxOut);
		else if (type == 2) ok = Dynamic(br, out, maxOut);
		if (!ok) return false;
	} while (!last);

	br.Drop(br.count & 7);
	br.Align();
	if (br.size - br.pos < 4) return false;
	uint32_t a = 1, b = 0;
	const uint8_t* p = out.data();
	for (size_t remaining = out.size(); remaining != 0;) {
		size_t n = remaining < 5552 ? remaining : 5552; 
		remaining -= n;
		while (n--) { a += *p++; b += a; }
		a %= 65521;
		b %= 65521;
	}
	const uint8_t* t = br.data + br.pos;
	const uint32_t expected = (uint32_t(t[0]) << 24) | (uint32_t(t[1]) << 16) | (uint32_t(t[2]) << 8) | t[3];
	return ((b << 16) | a) == expected;
}