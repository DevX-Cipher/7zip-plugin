#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <sstream>
#include <string>
#include <vector>
#include <cstdarg>
#include <share.h>
#include <shlobj.h>
#include <chrono>

#include "log.h"
#include "LzmaDec.h"
#include "Lzma2Dec.h"
#include "IArchive.h"
#include "MyCom.h"
#include "innoscript.h"


#pragma comment(lib, "shell32.lib")

class InnoSetupInstallerHandler {
public:
	struct FileInfo {
		std::string path;
		uint64_t uncompressedSize = 0;
		uint64_t compressedSize = 0;
		std::string sha256Hex;
		std::vector<uint8_t> decompressedData;

		bool hasChunkData = false;
		bool callOptimized = false;
		UInt64 chunkFileOffset = 0;
		int64_t chunkStreamCompressedSize = 0;
		int64_t chunkSubOffset = 0;
	};

	std::string version;
	std::vector<FileInfo> items;

	HRESULT Open(IInStream* stream, const UInt64* maxCheckStartPosition, IArchiveOpenCallback* callback);
	void Close();

	const std::vector<uint8_t>* GetFileData(size_t index);

private:

	IInStream* m_stream = nullptr;
	UInt64 m_fileSize = 0;

	std::map<UInt64, std::vector<char>> m_chunkCache;

	UInt64 GetSize();
	bool ReadArray(UInt64 offset, UInt64 size, std::vector<char>& out);
	uint8_t ReadU8(UInt64 offset);
	uint16_t ReadU16LE(UInt64 offset);
	uint32_t ReadU32LE(UInt64 offset);
	uint64_t ReadU64LE(UInt64 offset);

	int64_t FindUtf8String(UInt64 offset, UInt64 size, const std::string& needle);
	int64_t FindByteArray(UInt64 offset, UInt64 size, const uint8_t* pattern, size_t patternSize);

	struct InternalInfo {
		bool isValid = false;
		UInt64 signatureOffset = 0;
		std::string version;
	};

	struct OffsetTable {
		bool isValid = false;
		UInt64 tableOffset = 0;
		uint32_t revision = 0;
		uint32_t headerOffset = 0;
		uint32_t dataOffset = 0;
	};

	struct DataEntry {
		int64_t chunkSubOffset = 0;
		int64_t originalSize = 0;
		int64_t chunkCompressedSize = 0;
		std::vector<uint8_t> sha256;  // 32 bytes
		uint32_t startOffset = 0;
		bool callOptimized = false;
	};

	struct FileEntry {
		std::string destName;
		int32_t locationEntry = -1;
	};

	struct ChunkInfo {
		int64_t chunkCompressedSize = 0;
		UInt64 chunkFileOffset = 0;
		std::vector<int32_t> entryIndices;
	};

	InternalInfo Analyse();

	OffsetTable FindOffsetTable();                                           // _findOffsetTable
	std::vector<char> StripCRCChunks(const std::vector<char>& data);         // _stripCRCChunks
	std::vector<char> DecompressLZMA1(const std::vector<char>& baData, size_t expectedSize = 0);
	std::vector<char> ReadBlockStream(UInt64 offset, UInt64* consumed);      // _readBlockStream
	std::string ReadWideString(const std::vector<char>& data, int32_t offset, int32_t* newOffset);  // _readWideString
	std::vector<DataEntry> ParseDataEntries(const std::vector<char>& block2);                        // _parseDataEntries
	std::vector<FileEntry> ParseFileEntries(const std::vector<char>& block1, int32_t numFiles);       // _parseFileEntries
	bool ParseRealInnoSetup(UInt64 signatureOffset);                                                  // _parseRealInnoSetup
	std::vector<char> DecompressDataChunk(UInt64 chunkOffset, int64_t chunkCompressedSize);           // _decompressDataChunk

	bool ParseSyntheticFileEntries(UInt64 signatureOffset);
	void AddScriptItem(const std::vector<char>& block1, const std::vector<FileEntry>& files);
};

namespace {

	const uint8_t g_aRDlPtSMagic[] = { 0x72, 0x44, 0x6C, 0x50, 0x74, 0x53, 0xCD, 0xE6, 0xD7, 0x7B, 0x0B, 0x2A };
	const size_t g_nRDlPtSMagicSize = 12;

	bool InflateZlib(const uint8_t* in, size_t len, std::vector<char>& out)
	{
		size_t pos = 2;	// skip zlib header
		uint32_t buf = 0;
		int cnt = 0;
		bool err = false;

		auto bits = [&](int n) -> int {
			while (cnt < n) {
				if (pos >= len) { err = true; return 0; }
				buf |= (uint32_t)in[pos++] << cnt;
				cnt += 8;
			}
			int v = (int)(buf & ((1u << n) - 1));
			buf >>= n;
			cnt -= n;
			return v;
			};

		struct Huff { short count[16]; short sym[288]; };

		auto build = [](Huff& h, const uint8_t* lens, int n) {
			short offs[16] = {};
			memset(h.count, 0, sizeof(h.count));
			for (int i = 0; i < n; i++) h.count[lens[i]]++;
			for (int l = 1; l < 15; l++) offs[l + 1] = offs[l] + h.count[l];
			for (int i = 0; i < n; i++)
				if (lens[i]) h.sym[offs[lens[i]]++] = (short)i;
			};

		auto decode = [&](const Huff& h) -> int {
			int code = 0, first = 0, index = 0;
			for (int l = 1; l <= 15; l++) {
				code |= bits(1);
				int c = h.count[l];
				if (code - first < c) return h.sym[index + code - first];
				index += c;
				first = (first + c) << 1;
				code <<= 1;
			}
			err = true;
			return -1;
			};

		static const int lbase[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
		static const int lext[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
		static const int dbase[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
		static const int dext[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
		static const int order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };

		out.clear();
		int last = 0;
		do {
			last = bits(1);
			int type = bits(2);
			if (err || type == 3) return false;

			if (type == 0) {	// stored block
				buf = 0; cnt = 0;
				if (pos + 4 > len) return false;
				size_t n = in[pos] | ((size_t)in[pos + 1] << 8);
				pos += 4;
				if (n > len - pos) return false;
				out.insert(out.end(), in + pos, in + pos + n);
				pos += n;
				continue;
			}

			Huff lit, dist;
			uint8_t lens[320] = {};

			if (type == 1) {	// fixed codes
				for (int i = 0; i < 288; i++)
					lens[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
				build(lit, lens, 288);
				memset(lens, 5, 30);
				build(dist, lens, 30);
			}
			else {	// dynamic codes
				int nlit = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;
				uint8_t cl[19] = {};
				for (int i = 0; i < ncode; i++) cl[order[i]] = (uint8_t)bits(3);
				Huff ch;
				build(ch, cl, 19);

				for (int i = 0; i < nlit + ndist; ) {
					int s = decode(ch);
					if (err) return false;
					if (s < 16) { lens[i++] = (uint8_t)s; continue; }
					uint8_t v = 0;
					int rep;
					if (s == 16) {
						if (i == 0) return false;
						v = lens[i - 1];
						rep = 3 + bits(2);
					}
					else if (s == 17) rep = 3 + bits(3);
					else rep = 11 + bits(7);
					if (i + rep > nlit + ndist) return false;
					while (rep--) lens[i++] = v;
				}
				build(lit, lens, nlit);
				build(dist, lens + nlit, ndist);
			}

			for (;;) {
				int s = decode(lit);
				if (err) return false;
				if (s == 256) break;
				if (s < 256) { out.push_back((char)s); continue; }
				s -= 257;
				if (s >= 29) return false;
				int length = lbase[s] + bits(lext[s]);
				int d = decode(dist);
				if (err || d >= 30) return false;
				size_t back = (size_t)dbase[d] + bits(dext[d]);
				if (err || back > out.size()) return false;
				while (length--) out.push_back(out[out.size() - back]);
				if (out.size() > ((size_t)1 << 30)) return false;
			}
		} while (!last);

		return !err;
	}

	bool isSpaceChar(char c)
	{
		return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
	}

}  // namespace

UInt64 InnoSetupInstallerHandler::GetSize()
{
	if (m_fileSize != 0) return m_fileSize;
	if (!m_stream) return 0;

	UInt64 size = 0;
	m_stream->Seek(0, STREAM_SEEK_END, &size);
	m_fileSize = size;
	return size;
}

bool InnoSetupInstallerHandler::ReadArray(UInt64 offset, UInt64 size, std::vector<char>& out)
{
	out.clear();

	if (!m_stream || size == 0) return false;
	if (FAILED(m_stream->Seek(offset, STREAM_SEEK_SET, nullptr))) return false;

	out.resize((size_t)size);

	size_t totalRead = 0;
	while (totalRead < size) {
		UInt32 chunkRead = 0;
		HRESULT hr = m_stream->Read(out.data() + totalRead, (UInt32)(size - totalRead), &chunkRead);
		if (FAILED(hr) || chunkRead == 0) break;
		totalRead += chunkRead;
	}

	out.resize(totalRead);
	return totalRead > 0;
}

uint8_t InnoSetupInstallerHandler::ReadU8(UInt64 offset)
{
	std::vector<char> data;
	if (!ReadArray(offset, 1, data) || data.size() != 1) return 0;
	return (uint8_t)data[0];
}

uint16_t InnoSetupInstallerHandler::ReadU16LE(UInt64 offset)
{
	std::vector<char> data;
	if (!ReadArray(offset, 2, data) || data.size() != 2) return 0;
	return (uint16_t)((uint8_t)data[0] | ((uint16_t)(uint8_t)data[1] << 8));
}

uint32_t InnoSetupInstallerHandler::ReadU32LE(UInt64 offset)
{
	std::vector<char> data;
	if (!ReadArray(offset, 4, data) || data.size() != 4) return 0;
	return (uint8_t)data[0] | ((uint32_t)(uint8_t)data[1] << 8) | ((uint32_t)(uint8_t)data[2] << 16) | ((uint32_t)(uint8_t)data[3] << 24);
}

uint64_t InnoSetupInstallerHandler::ReadU64LE(UInt64 offset)
{
	std::vector<char> data;
	if (!ReadArray(offset, 8, data) || data.size() != 8) return 0;
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) {
		v |= ((uint64_t)(uint8_t)data[i]) << (8 * i);
	}
	return v;
}

int64_t InnoSetupInstallerHandler::FindUtf8String(UInt64 offset, UInt64 size, const std::string& needle)
{
	if (needle.empty()) return -1;
	return FindByteArray(offset, size, (const uint8_t*)needle.data(), needle.size());
}

int64_t InnoSetupInstallerHandler::FindByteArray(UInt64 offset, UInt64 size, const uint8_t* pattern, size_t patternSize)
{
	if (!m_stream || patternSize == 0) return -1;

	const UInt64 chunkSize = 1 << 24;
	UInt64 overlap = (patternSize > 0) ? (UInt64)(patternSize - 1) : 0;
	UInt64 pos = offset;
	UInt64 end = offset + size;


	int32_t nIterations = 0;

	while (pos < end) {
		nIterations++;
		if ((nIterations % 4) == 0) {
		}

		UInt64 readSize = std::min<UInt64>(chunkSize, end - pos);
		std::vector<char> data;
		if (!ReadArray(pos, readSize, data) || data.empty()) {
			break;
		}

		if (data.size() >= patternSize) {
			auto it = std::search(data.begin(), data.end(), (const char*)pattern, (const char*)pattern + patternSize);
			if (it != data.end()) {
				return (int64_t)(pos + std::distance(data.begin(), it));
			}
		}

		if (data.size() < readSize) {
			break;
		}

		UInt64 nAdvance = (readSize > overlap) ? (readSize - overlap) : readSize;
		if (nAdvance == 0) nAdvance = 1;
		pos += nAdvance;
	}
	return -1;
}

InnoSetupInstallerHandler::InternalInfo InnoSetupInstallerHandler::Analyse()
{
	InternalInfo result;

	const char* apszSignatures[] = { "Inno Setup Setup Data", "Inno Setup: Setup Data" };
	const int32_t nSignatureCount = 2;
	UInt64 nFileSize = GetSize();

	const UInt64 nQuickScanLimit = (UInt64)16 * 1024 * 1024;
	UInt64 nFirstPassSize = (nFileSize < nQuickScanLimit) ? nFileSize : nQuickScanLimit;

	for (int32_t i = 0; (i < nSignatureCount) && (!result.isValid); i++) {
		std::string sSignature = apszSignatures[i];

		int64_t nOffset = FindUtf8String(0, nFirstPassSize, sSignature);

		if (nOffset != -1) {
			result.isValid = true;
			result.signatureOffset = (UInt64)nOffset;

			const int32_t nWindowSize = 0x80;
			int64_t nRemaining = (int64_t)nFileSize - nOffset;
			if (nRemaining < 0) nRemaining = 0;

			int64_t nBytesToRead = (nRemaining < (int64_t)nWindowSize)
				? nRemaining
				: (int64_t)nWindowSize;

			if (nBytesToRead > 0) {
				std::vector<char> baData;
				ReadArray((UInt64)nOffset, (UInt64)nBytesToRead, baData);
				std::string sWindow(baData.begin(), baData.end());

				size_t nLeftBracket = sWindow.find('(');
				if (nLeftBracket != std::string::npos) {
					size_t nRightBracket = sWindow.find(')', nLeftBracket + 1);
					if ((nRightBracket != std::string::npos) && (nRightBracket > nLeftBracket)) {
						std::string sVersionCandidate =
							sWindow.substr(nLeftBracket + 1, nRightBracket - nLeftBracket - 1);

						size_t nStart = sVersionCandidate.find_first_not_of(" \t\r\n");
						size_t nEnd = sVersionCandidate.find_last_not_of(" \t\r\n");

						if (nStart != std::string::npos) {
							sVersionCandidate =
								sVersionCandidate.substr(nStart, nEnd - nStart + 1);
						}
						else {
							sVersionCandidate.clear();
						}

						result.version = sVersionCandidate;
					}
				}


				if (result.version.empty()) {
					size_t nSignaturePos = sWindow.find(sSignature);
					if (nSignaturePos != std::string::npos) {
						int32_t nSearchPos = (int32_t)(nSignaturePos + sSignature.size());
						while ((nSearchPos < (int32_t)sWindow.size()) && isSpaceChar(sWindow[nSearchPos])) {
							nSearchPos++;
						}
						if ((nSearchPos < (int32_t)sWindow.size()) && (sWindow[nSearchPos] == 'v')) {
							nSearchPos++;
						}
						int32_t nVersionStart = nSearchPos;
						while ((nSearchPos < (int32_t)sWindow.size()) &&
							(isdigit((unsigned char)sWindow[nSearchPos]) || (sWindow[nSearchPos] == '.') || (sWindow[nSearchPos] == '_'))) {
							nSearchPos++;
						}
						if (nSearchPos > nVersionStart) {
							result.version = sWindow.substr(nVersionStart, nSearchPos - nVersionStart);
						}
					}
				}
			}
		}
	}

	return result;
}

InnoSetupInstallerHandler::OffsetTable InnoSetupInstallerHandler::FindOffsetTable()
{
	OffsetTable result;
	result.isValid = false;

	UInt64 nFileSize = GetSize();

	const UInt64 nQuickScanLimit = (UInt64)16 * 1024 * 1024;
	UInt64 nFirstPassSize = (nFileSize < nQuickScanLimit) ? nFileSize : nQuickScanLimit;

	int64_t nTableOffset = FindByteArray(0, nFirstPassSize, g_aRDlPtSMagic, g_nRDlPtSMagicSize);

	if (nTableOffset == -1) {
		return result;
	}

	UInt64 nDataOffset = (UInt64)nTableOffset + g_nRDlPtSMagicSize;

	if (nDataOffset + 52 > nFileSize) {
		return result;
	}

	result.tableOffset = (UInt64)nTableOffset;
	result.revision = ReadU32LE(nDataOffset + 0);

	UInt64 nSizeForCheck = GetSize();

	uint32_t nHeaderOffsetOld = ReadU32LE(nDataOffset + 20);
	uint32_t nDataOffsetOld = ReadU32LE(nDataOffset + 24);
	uint64_t nHeaderOffsetNew = ReadU64LE(nDataOffset + 28);
	uint64_t nDataOffsetNew = ReadU64LE(nDataOffset + 36);

	logDebug("[InnoSetup]   FindOffsetTable DEBUG: headerOld=0x%X dataOld=0x%X headerNew=0x%llX dataNew=0x%llX revision=%u fileSize=0x%llX\n",
		nHeaderOffsetOld, nDataOffsetOld,
		(unsigned long long)nHeaderOffsetNew, (unsigned long long)nDataOffsetNew,
		result.revision, (unsigned long long)nSizeForCheck);

	if (result.revision >= 2) {
		result.headerOffset = (uint32_t)nHeaderOffsetNew;
		result.dataOffset = (uint32_t)nDataOffsetNew;
		logDebug("[InnoSetup]   FindOffsetTable: revision=%u -> using 64-bit Offset0/Offset1 layout\n", result.revision);
	}
	else {
		result.headerOffset = nHeaderOffsetOld;
		result.dataOffset = nDataOffsetOld;
		logDebug("[InnoSetup]   FindOffsetTable: revision=%u -> using 32-bit legacy layout\n", result.revision);
	}
	result.isValid = true;

	logDebug("[InnoSetup]   FindOffsetTable: tableOffset=0x%llX revision=%u headerOffset=0x%X dataOffset=0x%X fileSize=0x%llX\n",
		(unsigned long long)result.tableOffset, result.revision, result.headerOffset, result.dataOffset,
		(unsigned long long)GetSize());

	{
		std::vector<char> baRaw;
		if (ReadArray(nDataOffset, 52, baRaw) && baRaw.size() == 52) {
			char hexBuf[3 * 52 + 1];
			hexBuf[0] = 0;
			for (int i = 0; i < 52; i++) {
				char tmp[4];
				snprintf(tmp, sizeof(tmp), "%02X ", (uint8_t)baRaw[i]);
				strcat_s(hexBuf, tmp);
			}
			logDebug("[InnoSetup]   raw table bytes (52): %s\n", hexBuf);
		}
		else {
			logDebug("[InnoSetup]   raw table dump FAILED, got %zu bytes (wanted 52)\n", baRaw.size());
		}
	}

	return result;
}

std::vector<char> InnoSetupInstallerHandler::StripCRCChunks(const std::vector<char>& baData)
{
	std::vector<char> baResult;
	int32_t nPos = 0;
	int32_t nSize = (int32_t)baData.size();

	while (nPos < nSize) {
		if (nPos + 4 > nSize) break;

		nPos += 4;  // Skip chunk CRC32

		int32_t nRemaining = nSize - nPos;
		int32_t nChunkSize = (nRemaining < 4096) ? nRemaining : 4096;

		baResult.insert(baResult.end(),
			baData.begin() + nPos,
			baData.begin() + nPos + nChunkSize);

		nPos += nChunkSize;
	}

	return baResult;
}

std::vector<char> InnoSetupInstallerHandler::DecompressLZMA1(const std::vector<char>& baData, size_t expectedSize)
{
	if (baData.size() < 6)
		return {};

	const Byte* src = reinterpret_cast<const Byte*>(baData.data());
	const size_t srcLen = baData.size();
	const size_t nMaxOutput = (size_t)256 * 1024 * 1024;

	uint32_t dict = src[1] | ((uint32_t)src[2] << 8) | ((uint32_t)src[3] << 16) | ((uint32_t)src[4] << 24);
	const bool isLzma1 = (dict > 0) && (dict <= 0x10000000);

	if (expectedSize != 0)
	{
		if (expectedSize > nMaxOutput)
			return {};

		std::vector<char> out(expectedSize);
		SizeT outLen = expectedSize;
		ELzmaStatus st;
		SRes r;

		if (isLzma1)
		{
			SizeT inLen = srcLen - LZMA_PROPS_SIZE;
			r = LzmaDecode((Byte*)out.data(), &outLen, src + LZMA_PROPS_SIZE, &inLen,
				src, LZMA_PROPS_SIZE, LZMA_FINISH_ANY, &st, &g_Alloc);
		}
		else
		{
			SizeT inLen = srcLen - 1;
			r = Lzma2Decode((Byte*)out.data(), &outLen, src + 1, &inLen, src[0],
				LZMA_FINISH_ANY, &st, &g_Alloc);
		}

		if (r != SZ_OK || outLen != expectedSize)
			return {};
		return out;
	}

	const size_t kChunk = 1 << 20;
	std::vector<char> out;
	bool ok = false;

	if (isLzma1)
	{
		CLzmaDec dec;
		LzmaDec_Construct(&dec);
		if (LzmaDec_Allocate(&dec, src, LZMA_PROPS_SIZE, &g_Alloc) != SZ_OK)
			return {};
		LzmaDec_Init(&dec);

		size_t inPos = LZMA_PROPS_SIZE;
		for (;;)
		{
			const size_t old = out.size();
			out.resize(old + kChunk);

			SizeT inLen = (SizeT)(srcLen - inPos);
			SizeT outLen = (SizeT)kChunk;
			ELzmaStatus st;
			SRes r = LzmaDec_DecodeToBuf(&dec, (Byte*)out.data() + old, &outLen,
				src + inPos, &inLen, LZMA_FINISH_ANY, &st);

			out.resize(old + outLen);
			inPos += inLen;

			if (r != SZ_OK) break;
			if (st == LZMA_STATUS_FINISHED_WITH_MARK) { ok = true; break; }
			if (out.size() > nMaxOutput) break;
			if (inLen == 0 && outLen == 0) break;                  // no progress
			if (outLen < kChunk && inPos >= srcLen) { ok = true; break; }
		}
		LzmaDec_Free(&dec, &g_Alloc);
	}
	else
	{
		CLzma2Dec dec;
		Lzma2Dec_Construct(&dec);
		if (Lzma2Dec_Allocate(&dec, src[0], &g_Alloc) != SZ_OK)
			return {};
		Lzma2Dec_Init(&dec);

		size_t inPos = 1;   // byte 0 is the dictionary property
		for (;;)
		{
			const size_t old = out.size();
			out.resize(old + kChunk);

			SizeT inLen = (SizeT)(srcLen - inPos);
			SizeT outLen = (SizeT)kChunk;
			ELzmaStatus st;
			SRes r = Lzma2Dec_DecodeToBuf(&dec, (Byte*)out.data() + old, &outLen,
				src + inPos, &inLen, LZMA_FINISH_ANY, &st);

			out.resize(old + outLen);
			inPos += inLen;

			if (r != SZ_OK) break;
			if (st == LZMA_STATUS_FINISHED_WITH_MARK) { ok = true; break; }
			if (out.size() > nMaxOutput) break;
			if (inLen == 0 && outLen == 0) break;
			if (outLen < kChunk && inPos >= srcLen) { ok = true; break; }
		}
		Lzma2Dec_Free(&dec, &g_Alloc);
	}

	if (!ok || out.empty() || out.size() > nMaxOutput)
		return {};
	return out;
}

std::vector<char> InnoSetupInstallerHandler::ReadBlockStream(UInt64 offset, UInt64* consumed)
{
	UInt64 nFileSize = GetSize();

	{
		std::vector<char> baDump;
		if (ReadArray(offset, 16, baDump) && baDump.size() == 16) {
			char hexBuf[3 * 16 + 1];
			hexBuf[0] = 0;
			for (int i = 0; i < 16; i++) {
				char tmp[4];
				snprintf(tmp, sizeof(tmp), "%02X ", (uint8_t)baDump[i]);
				strcat_s(hexBuf, tmp);
			}
			logDebug("[InnoSetup]     ReadBlockStream @0x%llX raw16: %s\n", (unsigned long long)offset, hexBuf);
		}
		else {
			logDebug("[InnoSetup]     ReadBlockStream @0x%llX: failed to read 16 bytes for dump\n", (unsigned long long)offset);
		}
	}

	uint64_t nStoredSize = 0;
	uint8_t nCompressedFlag = 0;
	UInt64 nHeaderSize = 0;

	if (offset + 13 <= nFileSize) {
		uint64_t nTryStoredSize = ReadU64LE(offset + 4);
		uint8_t nTryFlag = ReadU8(offset + 12);
		bool bNewLooksSane = (nTryFlag == 0 || nTryFlag == 1)
			&& (offset + 13 + nTryStoredSize <= nFileSize);
		if (bNewLooksSane) {
			nStoredSize = nTryStoredSize;
			nCompressedFlag = nTryFlag;
			nHeaderSize = 13;
		}
	}

	if (nHeaderSize == 0 && offset + 9 <= nFileSize) {
		uint32_t nTryStoredSize32 = ReadU32LE(offset + 4);
		uint8_t nTryFlag = ReadU8(offset + 8);
		bool bOldLooksSane = (nTryFlag == 0 || nTryFlag == 1)
			&& (offset + 9 + (UInt64)nTryStoredSize32 <= nFileSize);
		if (bOldLooksSane) {
			nStoredSize = nTryStoredSize32;
			nCompressedFlag = nTryFlag;
			nHeaderSize = 9;
		}
	}

	if (nHeaderSize == 0) {
		logDebug("[InnoSetup]     ReadBlockStream @0x%llX: neither old(9) nor new(13) header format looked sane -- ABORT\n",
			(unsigned long long)offset);
		if (consumed) *consumed = 0;
		return std::vector<char>();
	}

	UInt64 nConsumed = nHeaderSize + nStoredSize;

	logDebug("[InnoSetup]     ReadBlockStream @0x%llX: headerSize=%llu storedSize=%llu compressedFlag=%u consumed=%llu (fileSize=0x%llX)\n",
		(unsigned long long)offset, (unsigned long long)nHeaderSize, (unsigned long long)nStoredSize, nCompressedFlag, (unsigned long long)nConsumed, (unsigned long long)nFileSize);

	if (offset + nConsumed > nFileSize) {
		logDebug("[InnoSetup]     ReadBlockStream @0x%llX: offset+consumed (0x%llX) exceeds fileSize -- ABORT\n",
			(unsigned long long)offset, (unsigned long long)(offset + nConsumed));
		if (consumed) *consumed = 0;
		return std::vector<char>();
	}
	std::vector<char> baStoredData;
	ReadArray(offset + nHeaderSize, (UInt64)nStoredSize, baStoredData);

	std::vector<char> baPayload = StripCRCChunks(baStoredData);

	if (consumed) *consumed = nConsumed;

	if (nCompressedFlag == 1) {
		std::vector<char> out = DecompressLZMA1(baPayload);
		if (out.empty() && baPayload.size() >= 5) {
			const uint8_t* p = (const uint8_t*)baPayload.data();
			logDebug("[InnoSetup] LZMA FAILED @0x%llX in=%zu first5=%02X %02X %02X %02X %02X\n",
				(unsigned long long)offset, baPayload.size(), p[0], p[1], p[2], p[3], p[4]);
		}
		return out;
	}

	return baPayload;
}

std::string InnoSetupInstallerHandler::ReadWideString(const std::vector<char>& baData, int32_t nOffset, int32_t* pnNewOffset)
{
	if (nOffset + 4 > (int32_t)baData.size()) {
		if (pnNewOffset) *pnNewOffset = nOffset;
		return std::string();
	}

	uint32_t nByteLen = (uint8_t)baData[nOffset] | ((uint32_t)(uint8_t)baData[nOffset + 1] << 8) |
		((uint32_t)(uint8_t)baData[nOffset + 2] << 16) | ((uint32_t)(uint8_t)baData[nOffset + 3] << 24);

	if (nByteLen == 0) {
		if (pnNewOffset) *pnNewOffset = nOffset + 4;
		return std::string();
	}

	if ((nByteLen > 0x1000000) || (nOffset + 4 + (int32_t)nByteLen > (int32_t)baData.size())) {
		if (pnNewOffset) *pnNewOffset = nOffset;
		return std::string();
	}

	std::string sResult;
	sResult.reserve(nByteLen / 2);

	const unsigned char* pData = (const unsigned char*)baData.data() + nOffset + 4;
	uint32_t nNumChars = nByteLen / 2;

	for (uint32_t i = 0; i < nNumChars; i++) {
		uint16_t nCodeUnit = pData[i * 2] | ((uint16_t)pData[i * 2 + 1] << 8);

		if (nCodeUnit < 0x80) {
			sResult.push_back((char)nCodeUnit);
		}
		else if (nCodeUnit < 0x800) {
			sResult.push_back((char)(0xC0 | (nCodeUnit >> 6)));
			sResult.push_back((char)(0x80 | (nCodeUnit & 0x3F)));
		}
		else {
			sResult.push_back((char)(0xE0 | (nCodeUnit >> 12)));
			sResult.push_back((char)(0x80 | ((nCodeUnit >> 6) & 0x3F)));
			sResult.push_back((char)(0x80 | (nCodeUnit & 0x3F)));
		}
	}

	if (pnNewOffset) *pnNewOffset = nOffset + 4 + (int32_t)nByteLen;

	return sResult;
}

std::vector<InnoSetupInstallerHandler::DataEntry> InnoSetupInstallerHandler::ParseDataEntries(const std::vector<char>& baBlock2)
{
	std::vector<DataEntry> listResult;

	int32_t nBlockSize = (int32_t)baBlock2.size();
	if (nBlockSize <= 0) return listResult;

	auto readLE64 = [](const char* p) -> int64_t {
		uint64_t v = 0;
		for (int i = 0; i < 8; i++) {
			v |= ((uint64_t)(uint8_t)p[i]) << (8 * i);
		}
		return (int64_t)v;
		};
	auto readLE32 = [](const char* p) -> uint32_t {
		return (uint8_t)p[0] | ((uint32_t)(uint8_t)p[1] << 8) | ((uint32_t)(uint8_t)p[2] << 16) | ((uint32_t)(uint8_t)p[3] << 24);
		};

	const int32_t nCandidateFieldBases[] = { 12, 16 };
	const int32_t nMinEntrySize = 68;
	const int32_t nMaxEntrySize = 128;
	const int64_t nSaneMaxSize = (int64_t)1 << 40;

	int32_t nBestEntrySize = 0;
	int32_t nBestFieldBase = 0;
	int32_t nBestSaneCount = -1;

	for (int32_t nCandidateSize = nMinEntrySize; nCandidateSize <= nMaxEntrySize; nCandidateSize++) {
		if (nBlockSize % nCandidateSize != 0) continue;

		int32_t nCandidateCount = nBlockSize / nCandidateSize;
		if (nCandidateCount <= 0) continue;

		for (int32_t nFieldBase : nCandidateFieldBases) {
			if (nFieldBase + 56 > nCandidateSize) continue;

			int32_t nSaneCount = 0;

			for (int32_t i = 0; i < nCandidateCount; i++) {
				const char* pEntry = baBlock2.data() + (i * nCandidateSize);

				int64_t nChunkSubOffset = readLE64(pEntry + nFieldBase);
				int64_t nOriginalSize = readLE64(pEntry + nFieldBase + 8);
				int64_t nChunkCompressedSize = readLE64(pEntry + nFieldBase + 16);

				bool bSane = (nChunkSubOffset >= 0) && (nChunkSubOffset < nSaneMaxSize) && (nOriginalSize >= 0) &&
					(nOriginalSize < nSaneMaxSize) && (nChunkCompressedSize >= 0) && (nChunkCompressedSize < nSaneMaxSize);

				if (bSane) nSaneCount++;
			}

			if (nSaneCount == nCandidateCount && nSaneCount > nBestSaneCount) {
				nBestSaneCount = nSaneCount;
				nBestEntrySize = nCandidateSize;
				nBestFieldBase = nFieldBase;
			}
		}
	}

	if (nBestEntrySize == 0) return listResult;

	int32_t nEntrySize = nBestEntrySize;
	int32_t nFieldBase = nBestFieldBase;
	int32_t nNumEntries = nBlockSize / nEntrySize;

	for (int32_t i = 0; i < nNumEntries; i++) {
		int32_t nBase = i * nEntrySize;
		const char* pEntry = baBlock2.data() + nBase;

		DataEntry entry;
		entry.startOffset = readLE32(pEntry + 8);
		entry.callOptimized = nEntrySize == 74 && (pEntry[72] & 0x10) != 0;
		entry.chunkSubOffset = readLE64(pEntry + nFieldBase);
		entry.originalSize = readLE64(pEntry + nFieldBase + 8);
		entry.chunkCompressedSize = readLE64(pEntry + nFieldBase + 16);
		entry.sha256.assign((const uint8_t*)pEntry + nFieldBase + 24, (const uint8_t*)pEntry + nFieldBase + 24 + 32);

		listResult.push_back(entry);
	}

	return listResult;
}

std::vector<InnoSetupInstallerHandler::FileEntry> InnoSetupInstallerHandler::ParseFileEntries(const std::vector<char>& baBlock1, int32_t nNumFiles)
{
	std::vector<FileEntry> listResult;

	auto readLE32At = [&](int32_t nOff) -> uint32_t {
		const unsigned char* p = (const unsigned char*)baBlock1.data() + nOff;
		return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
		};

	std::vector<char> baAppU16;
	{
		std::string sApp = "{app}";
		for (char c : sApp) { baAppU16.push_back(c); baAppU16.push_back('\0'); }
	}

	std::vector<char> baTmpU16;
	{
		std::string sTmp = "{tmp}";
		for (char c : sTmp) { baTmpU16.push_back(c); baTmpU16.push_back('\0'); }
	}

	std::vector<int32_t> listPatternPositions;

	{
		auto scanFor = [&](const std::vector<char>& needle) {
			auto it = baBlock1.begin();
			while (true) {
				it = std::search(it, baBlock1.end(), needle.begin(), needle.end());
				if (it == baBlock1.end()) break;
				listPatternPositions.push_back((int32_t)std::distance(baBlock1.begin(), it));
				++it;
			}
			};

		scanFor(baAppU16);
		scanFor(baTmpU16);

		std::sort(listPatternPositions.begin(), listPatternPositions.end());
	}

	logDebug("[InnoSetup]   ParseFileEntries: found %zu {app}/{tmp} pattern positions\n", listPatternPositions.size());
	if (listPatternPositions.empty()) {
		const size_t len = baBlock1.size();

		auto parseOne = [&](size_t& pos, FileEntry& e) -> bool {
			size_t p = pos;
			for (int s = 0; s < 10; s++) {
				if (p + 4 > len) return false;
				uint32_t n = readLE32At((int32_t)p);
				p += 4;
				if (n > len - p) return false;
				if (s == 1) {
					if (n == 0 || n > 1000 || baBlock1[p] != '{') return false;
					e.destName.assign(baBlock1.data() + p, n);
				}
				p += n;
			}
			if (p + 43 > len) return false;
			e.locationEntry = (int32_t)readLE32At((int32_t)p + 20);
			if (e.locationEntry < -1 || e.locationEntry >= nNumFiles) return false;
			if ((uint8_t)baBlock1[p + 42] > 1) return false;
			pos = p + 43;
			return true;
			};

		size_t bestStart = 0, bestCount = 0;
		for (size_t start = 0; start < len; start++) {
			size_t pos = start, count = 0;
			FileEntry e;
			while (parseOne(pos, e)) count++;
			if (count > bestCount) { bestCount = count; bestStart = start; }
		}

		size_t pos = bestStart;
		for (size_t i = 0; i < bestCount; i++) {
			FileEntry e;
			parseOne(pos, e);
			listResult.push_back(e);
		}
		logDebug("[InnoSetup]   ANSI parse: %zu entries\n", bestCount);
		return listResult;
	}

	const int32_t nDefaultNumericSize = 39;
	int32_t nBestScore = 0;
	int32_t nBestEntryStart = -1;
	int32_t nBestNumStrings = 0;
	int32_t nBestNumericSize = 0;

	std::vector<int32_t> listTestedStarts;

	const size_t nMaxCandidatesToTest = 2000;
	size_t nCandidatesTested = 0;

	for (size_t p = 0; p < listPatternPositions.size(); p++) {
		if (nCandidatesTested >= nMaxCandidatesToTest) break;
		int32_t nPatternPos = listPatternPositions[p];

		int32_t nDestNameOff = -1;

		for (int32_t nBack = 4; nBack < 500; nBack += 2) {
			int32_t nTestOff = nPatternPos - nBack;
			if (nTestOff < 4) break;

			uint32_t nLen = readLE32At(nTestOff);

			if ((nLen > 0) && (nLen < 2000) && (nLen % 2 == 0) && (nTestOff + 4 + (int32_t)nLen <= (int32_t)baBlock1.size())) {
				uint32_t nPrevLen = readLE32At(nTestOff - 4);
				if (nPrevLen == 0) nDestNameOff = nTestOff;
				break;
			}
		}

		if (nDestNameOff == -1) continue;

		int32_t nCandidateStart = nDestNameOff - 4;

		if (std::find(listTestedStarts.begin(), listTestedStarts.end(), nCandidateStart) != listTestedStarts.end()) {
			continue;
		}

		listTestedStarts.push_back(nCandidateStart);
		nCandidatesTested++;

		int32_t nOff = nCandidateStart;
		int32_t nStringCount = 0;

		for (int32_t s = 0; s < 20; s++) {
			int32_t nNewOff = 0;
			ReadWideString(baBlock1, nOff, &nNewOff);
			if (nNewOff == nOff) break;
			nStringCount++;
			nOff = nNewOff;
		}

		if (nStringCount < 2) continue;

		int32_t nStringsEnd = nOff;
		int32_t nProbeNumericSize = 0;

		int32_t nProbeLimit = ((nStringsEnd + 200) < ((int32_t)baBlock1.size() - 8))
			? (nStringsEnd + 200)
			: ((int32_t)baBlock1.size() - 8);

		for (int32_t nProbe = nStringsEnd; nProbe < nProbeLimit; nProbe++) {
			uint32_t nVal1 = readLE32At(nProbe);

			if (nVal1 == 0) {
				uint32_t nVal2 = readLE32At(nProbe + 4);

				if ((nVal2 > 4) &&
					(nVal2 < 2000) &&
					(nVal2 % 2 == 0) &&
					(nProbe + 8 + (int32_t)nVal2 <= (int32_t)baBlock1.size())) {

					nProbeNumericSize = nProbe - nStringsEnd;
					break;
				}
			}
		}

		if (nProbeNumericSize <= 0) nProbeNumericSize = nDefaultNumericSize;

		int32_t nScore = 0;
		int32_t nTrialOff = nCandidateStart;
		const int32_t nTrialCap = ((nNumFiles + 100) < 20000) ? (nNumFiles + 100) : 20000;

		for (int32_t nTrial = 0; nTrial < nTrialCap; nTrial++) {
			if (nTrialOff + 4 > (int32_t)baBlock1.size()) break;

			int32_t nTrialStrOff = nTrialOff;
			int32_t nTrialStrings = 0;

			for (int32_t s = 0; s < nStringCount; s++) {
				int32_t nNewOff = 0;
				ReadWideString(baBlock1, nTrialStrOff, &nNewOff);
				if (nNewOff == nTrialStrOff) break;
				nTrialStrings++;
				nTrialStrOff = nNewOff;
			}

			if (nTrialStrings < 2) break;

			if (nTrialStrOff + 20 <= (int32_t)baBlock1.size()) {
				int32_t nLocIdx = (int32_t)readLE32At(nTrialStrOff + 16);
				if ((nLocIdx >= 0) && (nLocIdx < nNumFiles)) nScore++;
			}

			nTrialOff = nTrialStrOff + nProbeNumericSize;
		}

		if (nScore > nBestScore) {
			nBestScore = nScore;
			nBestEntryStart = nCandidateStart;
			nBestNumStrings = nStringCount;
			nBestNumericSize = nProbeNumericSize;
			logDebug("[InnoSetup]   candidate %zu/%zu: new best score=%d strings=%d numericSize=%d\n",
				p, listPatternPositions.size(), nBestScore, nBestNumStrings, nBestNumericSize);
		}

		if ((p % 200) == 0) {
			logDebug("[InnoSetup]   ...scanned %zu/%zu candidates so far, bestScore=%d\n",
				p, listPatternPositions.size(), nBestScore);
		}

		if (nBestScore >= 10) break;
	}

	logDebug("[InnoSetup]   ParseFileEntries: candidate scan finished, bestScore=%d bestStart=%d\n",
		nBestScore, nBestEntryStart);

	if (nBestEntryStart == -1) return listResult;

	int32_t nAnchor = nBestEntryStart;

	for (int32_t nAttempt = 0; nAttempt < 500; nAttempt++) {
		int32_t nPrevStringsEnd = nAnchor - nBestNumericSize;
		if (nPrevStringsEnd < 4) break;

		bool bFoundPrev = false;
		int32_t nMaxLookback = nBestNumStrings * 2004;

		int32_t nSearchFrom = (nPrevStringsEnd - nMaxLookback > 0)
			? (nPrevStringsEnd - nMaxLookback)
			: 0;

		for (int32_t nTest = nPrevStringsEnd - (nBestNumStrings * 4);
			nTest >= nSearchFrom;
			nTest--) {

			if (nTest < 0) break;

			uint32_t nFirstLen = readLE32At(nTest);
			if (nFirstLen != 0) continue;

			int32_t nCheckOff = nTest;
			int32_t nCheckCount = 0;

			for (int32_t s = 0; s < nBestNumStrings; s++) {
				int32_t nNewOff = 0;
				ReadWideString(baBlock1, nCheckOff, &nNewOff);
				if (nNewOff == nCheckOff) break;
				nCheckCount++;
				nCheckOff = nNewOff;
			}

			if ((nCheckCount == nBestNumStrings) &&
				(nCheckOff == nPrevStringsEnd)) {

				if (nPrevStringsEnd + 20 <= (int32_t)baBlock1.size()) {
					int32_t nLocIdx = (int32_t)readLE32At(nPrevStringsEnd + 16);
					if ((nLocIdx >= 0) && (nLocIdx < nNumFiles)) {
						nAnchor = nTest;
						bFoundPrev = true;
						break;
					}
				}
			}
		}

		if (!bFoundPrev) break;
	}


	int32_t nOff = nAnchor;

	for (int32_t nEntry = 0; nEntry < nNumFiles + 100; nEntry++) {
		if (nOff + 4 > (int32_t)baBlock1.size()) break;

		std::vector<std::string> listStrings;
		int32_t nStrOff = nOff;

		for (int32_t i = 0; i < nBestNumStrings; i++) {
			int32_t nNewOff = 0;
			std::string sStr = ReadWideString(baBlock1, nStrOff, &nNewOff);
			if (nNewOff == nStrOff) break;
			listStrings.push_back(sStr);
			nStrOff = nNewOff;
		}

		if (listStrings.size() < 2) break;

		int32_t nNumOff = nStrOff;
		if (nNumOff + nBestNumericSize > (int32_t)baBlock1.size()) break;

		int32_t nLocationEntry = -1;
		if (nBestNumericSize >= 20) {
			nLocationEntry = (int32_t)readLE32At(nNumOff + 16);
		}

		FileEntry fileEntry;
		fileEntry.destName = listStrings.at(1);
		fileEntry.locationEntry = nLocationEntry;

		if (listStrings.at(0).empty())
			listResult.push_back(fileEntry);

		nOff = nNumOff + nBestNumericSize;
	}

	return listResult;
}

static std::vector<char> InnoLzmaDecodeStream(bool isLzma1, const Byte* props,
	const Byte* data, size_t dataLen, size_t maxOut)
{
	const size_t kChunk = 1 << 20;
	std::vector<char> out;
	bool ok = false;
	size_t inPos = 0;

	CLzmaDec d1;
	CLzma2Dec d2;

	if (isLzma1)
	{
		LzmaDec_Construct(&d1);
		if (LzmaDec_Allocate(&d1, props, LZMA_PROPS_SIZE, &g_Alloc) != SZ_OK) return {};
		LzmaDec_Init(&d1);
	}
	else
	{
		Lzma2Dec_Construct(&d2);
		if (Lzma2Dec_Allocate(&d2, props[0], &g_Alloc) != SZ_OK) return {};
		Lzma2Dec_Init(&d2);
	}

	for (;;)
	{
		const size_t old = out.size();
		out.resize(old + kChunk);

		SizeT inLen = (SizeT)(dataLen - inPos);
		SizeT outLen = (SizeT)kChunk;
		ELzmaStatus st;
		SRes r = isLzma1
			? LzmaDec_DecodeToBuf(&d1, (Byte*)out.data() + old, &outLen, data + inPos, &inLen, LZMA_FINISH_ANY, &st)
			: Lzma2Dec_DecodeToBuf(&d2, (Byte*)out.data() + old, &outLen, data + inPos, &inLen, LZMA_FINISH_ANY, &st);

		out.resize(old + outLen);
		inPos += inLen;

		if (r != SZ_OK) break;
		if (st == LZMA_STATUS_FINISHED_WITH_MARK) { ok = true; break; }
		if (out.size() > maxOut) break;
		if (inLen == 0 && outLen == 0) { ok = (inPos >= dataLen); break; }
		if (outLen < kChunk && inPos >= dataLen) { ok = true; break; }
	}

	if (isLzma1) LzmaDec_Free(&d1, &g_Alloc);
	else         Lzma2Dec_Free(&d2, &g_Alloc);

	if (!ok || out.empty() || out.size() > maxOut) return {};
	return out;
}

std::vector<char> InnoSetupInstallerHandler::DecompressDataChunk(UInt64 nChunkOffset, int64_t nChunkCompressedSize)
{
	UInt64 nFileSize = GetSize();

	if (nChunkOffset + 4 > nFileSize) return std::vector<char>();

	std::vector<char> baMagic;
	if (!ReadArray(nChunkOffset, 4, baMagic) || baMagic.size() != 4) return std::vector<char>();

	// Verify zlb magic
	if ((baMagic[0] != 'z') || (baMagic[1] != 'l') || (baMagic[2] != 'b') || ((uint8_t)baMagic[3] != 0x1A)) {
		return std::vector<char>();
	}

	int64_t nDataAfterMagic = nChunkCompressedSize;
	if (nDataAfterMagic > 4) nDataAfterMagic -= 4;

	UInt64 nAfterMagicOffset = nChunkOffset + 4;

	if (nAfterMagicOffset + nDataAfterMagic > nFileSize) {
		nDataAfterMagic = (int64_t)nFileSize - (int64_t)nAfterMagicOffset;
	}

	if (nDataAfterMagic <= 5) return std::vector<char>();

	std::vector<char> baHeader;
	if (!ReadArray(nAfterMagicOffset, 5, baHeader) || baHeader.size() != 5) return std::vector<char>();

	uint8_t z0 = (uint8_t)baHeader[0], z1 = (uint8_t)baHeader[1];
	if ((z0 & 0x0F) == 8 && ((z0 << 8) | z1) % 31 == 0) {
		std::vector<char> baComp, baOut;
		ReadArray(nAfterMagicOffset, (UInt64)nDataAfterMagic, baComp);
		if (!InflateZlib((const uint8_t*)baComp.data(), baComp.size(), baOut)) {
			logDebug("[InnoSetup] zlib FAILED @0x%llX\n", (unsigned long long)nChunkOffset);
			baOut.clear();
		}
		return baOut;
	}

	uint32_t nDictSize = (uint8_t)baHeader[1] | ((uint32_t)(uint8_t)baHeader[2] << 8) | ((uint32_t)(uint8_t)baHeader[3] << 16) |
		((uint32_t)(uint8_t)baHeader[4] << 24);
	bool bIsLzma1 = (nDictSize > 0) && (nDictSize <= 0x10000000);

	UInt64 nCompressedDataOffset = bIsLzma1 ? (nAfterMagicOffset + 5) : (nAfterMagicOffset + 1);
	int64_t nCompressedDataSize = bIsLzma1 ? (nDataAfterMagic - 5) : (nDataAfterMagic - 1);

	if (nCompressedDataSize <= 0) return std::vector<char>();

	std::vector<char> baCompressedSlice;
	if (!ReadArray(nCompressedDataOffset, (UInt64)nCompressedDataSize, baCompressedSlice)) {
		return std::vector<char>();
	}

	const size_t nMaxOutput = (size_t)1024 * 1024 * 1024;

	return InnoLzmaDecodeStream(
		bIsLzma1,
		reinterpret_cast<const Byte*>(baHeader.data()),
		reinterpret_cast<const Byte*>(baCompressedSlice.data()),
		baCompressedSlice.size(),
		nMaxOutput);
}

bool InnoSetupInstallerHandler::ParseRealInnoSetup(UInt64 /*signatureOffset*/)
{
	auto t0 = std::chrono::steady_clock::now();
	logDebug("[InnoSetup] ParseRealInnoSetup: BEGIN, calling FindOffsetTable...\n");

	OffsetTable offsetTable = FindOffsetTable();

	logDebug("[InnoSetup] FindOffsetTable done, isValid=%d headerOffset=0x%X dataOffset=0x%X\n",
		offsetTable.isValid, offsetTable.headerOffset, offsetTable.dataOffset);

	if (!offsetTable.isValid) {
		std::fprintf(stderr, "[diag] offset table (rDlPtS) NOT FOUND\n");
		return false;
	}

	UInt64 nSetup0Offset = offsetTable.headerOffset;
	UInt64 nDataStreamOffset = offsetTable.dataOffset;
	UInt64 nFileSize = GetSize();

	if ((nSetup0Offset >= nFileSize) || (nDataStreamOffset >= nFileSize)) {
		logDebug("[InnoSetup] ABORT: header/data offset OUT OF BOUNDS. headerOffset=0x%llX dataOffset=0x%llX fileSize=0x%llX\n",
			(unsigned long long)nSetup0Offset, (unsigned long long)nDataStreamOffset, (unsigned long long)nFileSize);
		std::fprintf(stderr, "[diag] header/data offset out of file bounds (fileSize=%llu)\n", (unsigned long long)nFileSize);
		return false;
	}

	if (nSetup0Offset + 64 > nFileSize) {
		std::fprintf(stderr, "[diag] setup-0 header + 64 bytes exceeds file size\n");
		return false;
	}

	{
		const int nDumpLen = 320;
		std::vector<char> baIdDump;
		if (ReadArray(nSetup0Offset, nDumpLen, baIdDump) && baIdDump.size() == (size_t)nDumpLen) {
			std::string sAsText;
			sAsText.reserve(nDumpLen);
			for (int i = 0; i < nDumpLen; i++) {
				unsigned char c = (unsigned char)baIdDump[i];
				sAsText.push_back((c >= 32 && c < 127) ? (char)c : '.');
			}
			logDebug("[InnoSetup]   setup0 @0x%llX first %d bytes as text: %s\n",
				(unsigned long long)nSetup0Offset, nDumpLen, sAsText.c_str());

			std::vector<char> hexBuf(3 * nDumpLen + 1, 0);
			for (int i = 0; i < nDumpLen; i++) {
				char tmp[4];
				snprintf(tmp, sizeof(tmp), "%02X ", (uint8_t)baIdDump[i]);
				strcat_s(hexBuf.data(), hexBuf.size(), tmp);
			}
			logDebug("[InnoSetup]   setup0 @0x%llX first %d bytes hex: %s\n",
				(unsigned long long)nSetup0Offset, nDumpLen, hexBuf.data());

			for (int i = 0; i + 9 <= nDumpLen; i++) {
				uint32_t storedSize = (uint8_t)baIdDump[i + 4] | ((uint32_t)(uint8_t)baIdDump[i + 5] << 8)
					| ((uint32_t)(uint8_t)baIdDump[i + 6] << 16) | ((uint32_t)(uint8_t)baIdDump[i + 7] << 24);
				uint8_t flag = (uint8_t)baIdDump[i + 8];
				if (storedSize > 100 && storedSize < 10 * 1024 * 1024 && (flag == 0 || flag == 1)) {
					logDebug("[InnoSetup]     candidate block header @ +%d (0x%X from setup0): storedSize=%u flag=%u\n",
						i, i, storedSize, flag);
				}
			}
		}
	}

	UInt64 nBlock1Offset = nSetup0Offset + 64;
	UInt64 nBlock1Consumed = 0;
	std::vector<char> baBlock1;
	{
		logDebug("[InnoSetup]   --- probing candidate block1 offsets (byte-by-byte, real attempt) ---\n");

		const int64_t nSearchStart = 20;
		const int64_t nSearchEnd = 65536;

		int nLoggedCandidates = 0;
		const int nMaxLogCandidates = 60;

		for (int64_t nDelta = nSearchStart; nDelta <= nSearchEnd; nDelta++) {
			UInt64 nCandidate = nSetup0Offset + (UInt64)nDelta;
			if (nCandidate + 9 > nFileSize) break;

			uint64_t nCandStoredSizeNew = ReadU64LE(nCandidate + 4);
			uint8_t nCandFlagNew = ReadU8(nCandidate + 12);
			bool bWorthTryingNew = (nCandStoredSizeNew > 0)
				&& (nCandidate + 13 + nCandStoredSizeNew <= nFileSize)
				&& (nCandFlagNew == 0 || nCandFlagNew == 1);

			uint32_t nCandStoredSizeOld = ReadU32LE(nCandidate + 4);
			uint8_t nCandFlagOld = ReadU8(nCandidate + 8);
			bool bWorthTryingOld = (nCandStoredSizeOld > 0)
				&& (nCandidate + 9 + (UInt64)nCandStoredSizeOld <= nFileSize)
				&& (nCandFlagOld == 0 || nCandFlagOld == 1);

			uint64_t nCandStoredSize = bWorthTryingNew ? nCandStoredSizeNew : nCandStoredSizeOld;
			uint8_t nCandFlag = bWorthTryingNew ? nCandFlagNew : nCandFlagOld;
			bool bWorthTrying = bWorthTryingNew || bWorthTryingOld;

			if (!bWorthTrying) continue;

			if (nLoggedCandidates < nMaxLogCandidates) {
				logDebug("[InnoSetup]     raw candidate +%lld (0x%llX): storedSize=%u flag=%u\n",
					(long long)nDelta, (unsigned long long)nCandidate, nCandStoredSize, nCandFlag);
				nLoggedCandidates++;
			}

			UInt64 nTryConsumed = 0;
			std::vector<char> baTry = ReadBlockStream(nCandidate, &nTryConsumed);

			if (baTry.empty() && nCandStoredSize > 100000) {
				std::vector<char> baExtra;
				if (ReadArray(nCandidate + 9, 32, baExtra) && baExtra.size() == 32) {
					std::string hexBuf;
					char tmp[4];
					for (unsigned char c : baExtra) {
						snprintf(tmp, sizeof(tmp), "%02X ", c);
						hexBuf += tmp;
					}
					logDebug("[InnoSetup]     FAILED candidate +%lld extra 32 raw bytes (post header, pre-strip): %s\n",
						(long long)nDelta, hexBuf.c_str());
				}
			}

			if (!baTry.empty()) {
				bool bLooksLikeHeader = false;
				if (baTry.size() >= 8) {
					uint32_t nFirstStrLen = (uint8_t)baTry[0] | ((uint32_t)(uint8_t)baTry[1] << 8)
						| ((uint32_t)(uint8_t)baTry[2] << 16) | ((uint32_t)(uint8_t)baTry[3] << 24);
					bLooksLikeHeader = (nFirstStrLen > 0) && (nFirstStrLen < 512)
						&& (4 + nFirstStrLen + 4 <= baTry.size());
				}

				bool bPlausibleSize = baTry.size() >= 512;

				logDebug("[InnoSetup]     candidate +%lld (0x%llX): storedSize=%u flag=%u -> decompressed size=%zu looksLikeHeader=%d plausibleSize=%d\n",
					(long long)nDelta, (unsigned long long)nCandidate, nCandStoredSize, nCandFlag, baTry.size(),
					bLooksLikeHeader, bPlausibleSize);

				if (bLooksLikeHeader && bPlausibleSize && baBlock1.empty()) {
					nBlock1Offset = nCandidate;
					nBlock1Consumed = nTryConsumed;
					baBlock1 = std::move(baTry);
					logDebug("[InnoSetup]     ^ ACCEPTED as real block1 (delta=%lld)\n", (long long)nDelta);
					break;
				}
			}
		}
		logDebug("[InnoSetup]   --- end probe ---\n");
	}

	if (baBlock1.empty()) {
		logDebug("[InnoSetup] Reading block stream 1 at default 0x%llX (probe found nothing)...\n", (unsigned long long)nBlock1Offset);
		baBlock1 = ReadBlockStream(nBlock1Offset, &nBlock1Consumed);
	}

	logDebug("[InnoSetup] block1 size=%zu consumed=%llu (%.2fs elapsed)\n",
		baBlock1.size(), (unsigned long long)nBlock1Consumed,
		std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
	if (baBlock1.empty()) {
		std::fprintf(stderr, "[diag] block stream 1 (at 0x%llx) came back EMPTY\n", (unsigned long long)nBlock1Offset);
		return false;
	}

	UInt64 nBlock2Offset = nBlock1Offset + nBlock1Consumed;
	UInt64 nBlock2Consumed = 0;
	logDebug("[InnoSetup] Reading block stream 2 at 0x%llX...\n", (unsigned long long)nBlock2Offset);
	std::vector<char> baBlock2 = ReadBlockStream(nBlock2Offset, &nBlock2Consumed);
	logDebug("[InnoSetup] block2 size=%zu consumed=%llu (%.2fs elapsed)\n",
		baBlock2.size(), (unsigned long long)nBlock2Consumed,
		std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
	if (baBlock2.empty()) {
		std::fprintf(stderr, "[diag] block stream 2 (at 0x%llx) came back EMPTY\n", (unsigned long long)nBlock2Offset);
		return false;
	}

	{
		size_t nDumpLen = baBlock2.size() < 220 ? baBlock2.size() : 220;
		std::string hexBuf;
		hexBuf.reserve(nDumpLen * 3);
		char tmp[4];
		for (size_t i = 0; i < nDumpLen; i++) {
			snprintf(tmp, sizeof(tmp), "%02X ", (uint8_t)baBlock2[i]);
			hexBuf += tmp;
		}
		logDebug("[InnoSetup]   block2 first %zu bytes hex: %s\n", nDumpLen, hexBuf.c_str());
	}

	logDebug("[InnoSetup] Calling ParseDataEntries (block2 size=%zu)...\n", baBlock2.size());
	std::vector<DataEntry> listDataEntries = ParseDataEntries(baBlock2);
	logDebug("[InnoSetup] ParseDataEntries done: %zu entries (%.2fs elapsed)\n",
		listDataEntries.size(),
		std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
	if (listDataEntries.empty()) {
		std::fprintf(stderr, "[diag] ParseDataEntries produced 0 entries (block2 size=%zu)\n", baBlock2.size());
		return false;
	}

	int32_t nNumDataEntries = (int32_t)listDataEntries.size();

	logDebug("[InnoSetup] Calling ParseFileEntries (numDataEntries=%d, block1 size=%zu)...\n",
		nNumDataEntries, baBlock1.size());
	InnoScript::Result script = InnoScript::Build(baBlock1, version);
	logDebug("[InnoSetup] InnoScript ok=%d numLocations=%d expected=%d version='%s'\n",
		(int)script.ok, (int)script.numLocations, nNumDataEntries, version.c_str());
	script.ok = script.ok && script.numLocations == nNumDataEntries;

	std::vector<FileEntry> listFileEntries;
	if (script.ok) {
		for (const auto& f : script.files) {
			FileEntry e;
			e.destName = f.dest;
			e.locationEntry = f.location;
			listFileEntries.push_back(e);
		}
	}
	else {
		listFileEntries = ParseFileEntries(baBlock1, nNumDataEntries);
	}
	logDebug("[InnoSetup] ParseFileEntries done: %zu entries (%.2fs elapsed)\n",
		listFileEntries.size(),
		std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
	if (listFileEntries.empty()) {
		std::fprintf(stderr, "[diag] ParseFileEntries produced 0 entries (no {app}/{tmp} pattern matched?)\n");
		return false;
	}

	std::vector<ChunkInfo> listChunks;
	UInt64 nCurrentChunkOffset = nDataStreamOffset;

	for (int32_t i = 0; i < nNumDataEntries; i++) {
		int64_t nCCS = listDataEntries.at(i).chunkCompressedSize;
		bool bFound = false;

		for (size_t j = 0; j < listChunks.size(); j++) {
			if (listChunks[j].chunkCompressedSize == nCCS) {
				listChunks[j].entryIndices.push_back(i);
				bFound = true;
				break;
			}
		}

		if (!bFound) {
			ChunkInfo chunk;
			chunk.chunkCompressedSize = nCCS;
			chunk.chunkFileOffset = nCurrentChunkOffset;
			chunk.entryIndices.push_back(i);
			listChunks.push_back(chunk);
			nCurrentChunkOffset += (UInt64)nCCS + 4;
		}
	}

	std::map<int32_t, UInt64> mapEntryChunkFileOffset;
	std::map<int32_t, int64_t> mapEntryChunkCompressedSize;

	for (size_t cIdx = 0; cIdx < listChunks.size(); cIdx++) {
		const ChunkInfo& chunk = listChunks[cIdx];
		for (size_t j = 0; j < chunk.entryIndices.size(); j++) {
			int32_t nEntryIdx = chunk.entryIndices[j];
			mapEntryChunkFileOffset[nEntryIdx] = chunk.chunkFileOffset;
			mapEntryChunkCompressedSize[nEntryIdx] = chunk.chunkCompressedSize;
		}
	}

	std::map<std::string, std::vector<int32_t>> seen;
	for (size_t i = 0; i < listFileEntries.size(); i++) {
		const FileEntry& fileEntry = listFileEntries[i];
		int32_t nLocIdx = fileEntry.locationEntry;

		if ((nLocIdx < 0) || (nLocIdx >= nNumDataEntries)) continue;

		const DataEntry& dataEntry = listDataEntries.at((size_t)nLocIdx);

		std::string sFileName = fileEntry.destName;
		std::replace(sFileName.begin(), sFileName.end(), '\\', '/');

		FileInfo info;
		std::string key = sFileName;
		for (char& c : key) c = (char)tolower((unsigned char)c);

		std::vector<int32_t>& locs = seen[key];
		if (std::find(locs.begin(), locs.end(), nLocIdx) != locs.end())
			continue;
		if (!locs.empty()) {
			size_t slash = sFileName.find_last_of('/');
			size_t dot = sFileName.find_last_of('.');
			if (dot == std::string::npos || (slash != std::string::npos && dot < slash))
				dot = sFileName.size();
			sFileName.insert(dot, "," + std::to_string(locs.size()));
		}
		locs.push_back(nLocIdx);

		info.path = sFileName;
		info.uncompressedSize = (uint64_t)dataEntry.originalSize;
		info.compressedSize = (uint64_t)dataEntry.chunkCompressedSize;

		{
			static const char* pszHex = "0123456789abcdef";
			std::string sHex;
			sHex.reserve(dataEntry.sha256.size() * 2);
			for (uint8_t b : dataEntry.sha256) {
				sHex.push_back(pszHex[b >> 4]);
				sHex.push_back(pszHex[b & 0x0F]);
			}
			info.sha256Hex = sHex;
		}

		if (dataEntry.originalSize == 0) {
			items.push_back(info);
			continue;
		}

		info.hasChunkData = true;
		info.chunkFileOffset = nDataStreamOffset + dataEntry.startOffset;
		info.chunkStreamCompressedSize = dataEntry.chunkCompressedSize + 4;
		info.chunkSubOffset = dataEntry.chunkSubOffset;
		info.callOptimized = dataEntry.callOptimized;

		items.push_back(std::move(info));
	}

	if (!items.empty() && script.ok) {
		script.extras.push_back({ "install_script.iss", script.script });
		for (const auto& x : script.extras) {
			FileInfo info;
			info.path = x.first;
			info.uncompressedSize = x.second.size();
			info.decompressedData.assign(x.second.begin(), x.second.end());
			items.push_back(std::move(info));
		}
	}
	else if (!items.empty()) {
		AddScriptItem(baBlock1, listFileEntries);
	}

	return !items.empty();
}

bool InnoSetupInstallerHandler::ParseSyntheticFileEntries(UInt64 signatureOffset)
{
	UInt64 nFileSize = GetSize();

	UInt64 nOffset = signatureOffset;

	UInt64 nMaxScan = ((signatureOffset + 0x100) < nFileSize)
		? (signatureOffset + 0x100)
		: nFileSize;


	while (nOffset < nMaxScan) {
		uint8_t nByte = ReadU8(nOffset);
		if (nByte == 0) { nOffset++; break; }
		nOffset++;
	}

	if (nOffset + 4 > nFileSize) return false;

	std::vector<char> baMagic;
	if (!ReadArray(nOffset, 4, baMagic) || baMagic.size() != 4) return false;
	if (std::memcmp(baMagic.data(), "ISDF", 4) != 0) return false;

	nOffset += 4;

	if (nOffset + 4 > nFileSize) return false;
	uint32_t nNumberOfFiles = ReadU32LE(nOffset);
	nOffset += 4;

	if (nOffset + 8 > nFileSize) return false;
	nOffset += 8;

	for (uint32_t i = 0; i < nNumberOfFiles; i++) {
		if (nOffset + 2 > nFileSize) break;
		uint16_t nNameLen = ReadU16LE(nOffset);
		nOffset += 2;

		if (nOffset + nNameLen > nFileSize) break;
		std::vector<char> baName;
		ReadArray(nOffset, nNameLen, baName);
		std::string sFileName(baName.begin(), baName.end());
		nOffset += nNameLen;

		if (nOffset + 8 > nFileSize) break;
		uint64_t nDataOffset = ReadU64LE(nOffset);
		nOffset += 8;

		if (nOffset + 8 > nFileSize) break;
		uint64_t nDataSize = ReadU64LE(nOffset);
		nOffset += 8;

		if (nOffset + 4 > nFileSize) break;
		nOffset += 4;

		FileInfo info;
		info.path = sFileName;
		info.uncompressedSize = nDataSize;
		info.compressedSize = nDataSize;

		if (nDataSize > 0) {
			std::vector<char> baFileData;
			ReadArray(nDataOffset, nDataSize, baFileData);
			info.decompressedData.assign(baFileData.begin(), baFileData.end());
		}

		items.push_back(std::move(info));
	}

	return !items.empty();
}

void InnoSetupInstallerHandler::AddScriptItem(const std::vector<char>& block1, const std::vector<FileEntry>& files)
{
	static const char* const kNames[] = {
		"AppName", "AppVerName", "AppId", "AppCopyright", "AppPublisher",
		"AppPublisherURL", "AppSupportPhone", "AppSupportURL", "AppUpdatesURL",
		"AppVersion", "DefaultDirName", "DefaultGroupName",
		"UninstallFilesDir", "UninstallDisplayName", "UninstallDisplayIcon", "AppMutex"
	};

	std::string s = "\xEF\xBB\xBF";  // UTF-8 BOM
	s += "; Reconstructed from the compiled installer, not the original script\r\n";
	s += "; Inno Setup version: " + version + "\r\n\r\n[Setup]\r\n";

	int32_t off = 0;
	for (const char* name : kNames)
	{
		int32_t next = off;
		const std::string value = ReadWideString(block1, off, &next);
		if (next == off)
			break;
		off = next;
		if (value.empty() || value.find_first_of("\r\n") != std::string::npos)
			continue;
		s += name;
		s += "=" + value + "\r\n";
	}

	s += "\r\n[Files]\r\n";
	for (const FileEntry& f : files)
	{
		if (f.destName.empty() || f.locationEntry < 0)
			continue;
		const size_t slash = f.destName.find_last_of('\\');
		const std::string dir = (slash == std::string::npos) ? "{app}" : f.destName.substr(0, slash);
		s += "Source: \"" + f.destName + "\"; DestDir: \"" + dir + "\"\r\n";
	}

	FileInfo info;
	info.path = "install_script.iss";
	info.uncompressedSize = s.size();
	info.decompressedData.assign(s.begin(), s.end());
	items.push_back(std::move(info));
}

const std::vector<uint8_t>* InnoSetupInstallerHandler::GetFileData(size_t index)
{
	if (index >= items.size()) return nullptr;

	FileInfo& info = items[index];

	if (!info.decompressedData.empty() || info.uncompressedSize == 0) {
		return &info.decompressedData;
	}

	if (!info.hasChunkData) return &info.decompressedData;

	auto cacheIt = m_chunkCache.find(info.chunkFileOffset);
	if (cacheIt == m_chunkCache.end()) {
		std::vector<char> baDecompressed = DecompressDataChunk(info.chunkFileOffset, info.chunkStreamCompressedSize);

		if (baDecompressed.empty()) {
			std::fprintf(stderr, "[InnoSetup] Failed to decompress data chunk at offset %llu\n",
				(unsigned long long)info.chunkFileOffset);
			return nullptr;
		}

		auto insertResult = m_chunkCache.emplace(info.chunkFileOffset, std::move(baDecompressed));
		cacheIt = insertResult.first;
	}

	const std::vector<char>& baChunk = cacheIt->second;
	int64_t nSubOffset = info.chunkSubOffset;
	int64_t nSize = (int64_t)info.uncompressedSize;

	if (nSubOffset < 0 || nSubOffset + nSize >(int64_t)baChunk.size()) {
		std::fprintf(stderr, "[InnoSetup] File data exceeds chunk boundary: offset %lld size %lld chunk size %zu\n",
			(long long)nSubOffset, (long long)nSize, baChunk.size());
		return nullptr;
	}

	info.decompressedData.assign(baChunk.begin() + nSubOffset, baChunk.begin() + nSubOffset + nSize);
	if (info.callOptimized) {
		std::vector<uint8_t>& d = info.decompressedData;
		for (size_t base = 0; base < d.size(); base += 0x10000) {
			size_t size = std::min<size_t>(0x10000, d.size() - base);
			for (size_t i = 0; i + 4 < size; ) {
				uint8_t* p = d.data() + base + i;
				if (p[0] != 0xE8 && p[0] != 0xE9) { i++; continue; }
				if (p[4] == 0x00 || p[4] == 0xFF) {
					uint32_t addr = (uint32_t)(base + i + 5) & 0xFFFFFF;
					uint32_t rel = p[1] | (p[2] << 8) | (p[3] << 16);
					rel -= addr;
					if (rel & 0x800000) p[4] = (uint8_t)~p[4];
					p[1] = (uint8_t)rel;
					p[2] = (uint8_t)(rel >> 8);
					p[3] = (uint8_t)(rel >> 16);
				}
				i += 5;
			}
		}
	}

	return &info.decompressedData;
}

HRESULT InnoSetupInstallerHandler::Open(IInStream* stream, const UInt64* /*maxCheckStartPosition*/, IArchiveOpenCallback* callback)
{
	Close();

	m_stream = stream;
	m_fileSize = 0;

	logDebug("[InnoSetup] InnoSetupInstallerHandler::Open CALLED, calling Analyse()...\n");

	InternalInfo info = Analyse();

	logDebug("[InnoSetup] Analyse() returned isValid=%d signatureOffset=0x%llX version='%s'\n",
		info.isValid, (unsigned long long)info.signatureOffset, info.version.c_str());

	if (!info.isValid) {
		logDebug("[InnoSetup] Analyse() FAILED -- returning S_FALSE from Open()\n");
		Close();
		return S_FALSE;
	}

	version = info.version;

	if (callback) {
		UInt64 total = GetSize();
		callback->SetTotal(nullptr, &total);
	}

	bool parsedReal = ParseRealInnoSetup(info.signatureOffset);

	if (!parsedReal) {
		items.clear();
		if (!ParseSyntheticFileEntries(info.signatureOffset)) {
			Close();
			return S_FALSE;
		}
	}

	return S_OK;
}

void InnoSetupInstallerHandler::Close()
{
	version.clear();
	items.clear();
	m_chunkCache.clear();
	m_stream = nullptr;
	m_fileSize = 0;
}