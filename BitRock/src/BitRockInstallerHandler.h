#pragma once
#include <algorithm>
#include <cstring>
#include <cwchar>
#include <deque>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "Alloc.h"
#include "MyCom.h"
#include "UTFConvert.h"
#include "StreamUtils.h"
#include "zlib_decoder.h"
#include "LzmaDec.h"
#include "bzip2_decoder.h"

class BitRockInstallerHandler
{
public:
	struct Block { UInt32 page, offset, size; };

	struct FileInfo
	{
		UString path;
		bool isDir = false;
		UInt64 mtime = 0;
		UInt64 size = 0;
		std::vector<Block> blocks;
	};

	std::vector<FileInfo> items;
	UInt64 archiveEnd = 0;

	void Clear()
	{
		items.clear();
		_pageOffsets.clear();
		_pageSizes.clear();
		_cache.clear();
		_stream.Release();
		archiveEnd = 0;
	}

	HRESULT Open(IInStream *stream)
	{
		Clear();
		_stream = stream;
		RINOK(stream->Seek(0, STREAM_SEEK_END, &_fileSize));

		Byte mz[2];
		if (_fileSize < 0x40 || ReadAt(0, mz, 2) != S_OK || mz[0] != 'M' || mz[1] != 'Z')
			return S_FALSE;

		UInt64 overlay = 0;
		if (FindOverlay(overlay) == S_OK && overlay < _fileSize)
		{
			std::vector<Byte> buf((size_t)(std::min<UInt64>)(_fileSize - overlay, 1 << 18));
			RINOK(ReadAt(overlay, buf.data(), buf.size()));
			const std::string text(buf.begin(), buf.end());
			const std::string key = "dist-endoffset";
			for (size_t p = text.find(key); p != std::string::npos; p = text.find(key, p + 1))
			{
				size_t q = p + key.size();
				while (q < text.size() && (text[q] == ' ' || text[q] == '\t' || text[q] == '\r' || text[q] == '\n'))
					q++;
				UInt64 v = 0;
				while (q < text.size() && text[q] >= '0' && text[q] <= '9' && v <= _fileSize)
					v = v * 10 + (text[q++] - '0');
				if (TryLayout(v) == S_OK)
					return S_OK;
			}
		}

		const size_t tailSize = (size_t)(std::min<UInt64>)(_fileSize, 1 << 22);
		std::vector<Byte> tail(tailSize);
		RINOK(ReadAt(_fileSize - tailSize, tail.data(), tailSize));
		for (size_t i = tailSize >= 7 ? tailSize - 7 + 1 : 0; i-- > 0;)
			if (memcmp(&tail[i], "CFS0002", 7) == 0)
				if (TryLayout(_fileSize - tailSize + i + 7) == S_OK)
					return S_OK;

		return S_FALSE;
	}

	HRESULT GetPage(UInt32 index, const std::vector<Byte> *&page)
	{
		for (const auto &c : _cache)
			if (c.first == index)
			{
				page = &c.second;
				return S_OK;
			}
		if (index >= _pageSizes.size())
			return S_FALSE;
		std::vector<Byte> raw(_pageSizes[index]), dec;
		if (!raw.empty())
		{
			RINOK(ReadAt(_pageOffsets[index], raw.data(), raw.size()));
		}
		RINOK(Decompress(raw, dec));
		if (_cache.size() >= 8)
			_cache.pop_front();
		_cache.emplace_back(index, std::move(dec));
		page = &_cache.back().second;
		return S_OK;
	}

private:
	CMyComPtr<IInStream> _stream;
	UInt64 _fileSize = 0;
	std::vector<UInt64> _pageOffsets;
	std::vector<UInt32> _pageSizes;
	std::deque<std::pair<UInt32, std::vector<Byte>>> _cache;

	static UInt32 Be32(const Byte *p)
	{
		return ((UInt32)p[0] << 24) | ((UInt32)p[1] << 16) | ((UInt32)p[2] << 8) | p[3];
	}
	static UInt32 Le32(const Byte *p)
	{
		return ((UInt32)p[3] << 24) | ((UInt32)p[2] << 16) | ((UInt32)p[1] << 8) | p[0];
	}

	HRESULT ReadAt(UInt64 pos, void *data, size_t size)
	{
		RINOK(_stream->Seek((Int64)pos, STREAM_SEEK_SET, NULL));
		return ReadStream_FALSE(_stream, data, size);
	}

	HRESULT FindOverlay(UInt64 &overlay)
	{
		Byte h[24];
		RINOK(ReadAt(0x3C, h, 4));
		const UInt32 pe = Le32(h);
		RINOK(ReadAt(pe, h, 24));
		if (memcmp(h, "PE\0\0", 4) != 0)
			return S_FALSE;
		const unsigned numSections = h[6] | (h[7] << 8);
		const UInt64 table = (UInt64)pe + 24 + (h[20] | (h[21] << 8));
		overlay = 0;
		for (unsigned i = 0; i < numSections; i++)
		{
			Byte s[40];
			RINOK(ReadAt(table + i * 40, s, 40));
			const UInt32 size = Le32(s + 16), ptr = Le32(s + 20);
			if (size && ptr)
				overlay = (std::max<UInt64>)(overlay, (UInt64)ptr + size);
		}
		return S_OK;
	}

	HRESULT TryLayout(UInt64 end)
	{
		if (end < 16 || end > _fileSize)
			return S_FALSE;
		Byte s[16];
		RINOK(ReadAt(end - 16, s, 16));
		if (memcmp(s + 9, "CFS0002", 7) != 0)
			return S_FALSE;
		const UInt32 indexSize = Be32(s), numPages = Be32(s + 4);
		const UInt64 tail = (UInt64)16 + indexSize + (UInt64)numPages * 20;
		if (indexSize == 0 || indexSize > (1u << 28) || numPages > (1u << 22) || tail > end)
			return S_FALSE;

		std::vector<Byte> table((size_t)numPages * 4);
		const UInt64 sizesPos = end - 16 - indexSize - table.size();
		if (!table.empty())
		{
			RINOK(ReadAt(sizesPos, table.data(), table.size()));
		}
		_pageSizes.resize(numPages);
		_pageOffsets.resize(numPages);
		UInt64 total = 0;
		for (UInt32 i = 0; i < numPages; i++)
		{
			_pageSizes[i] = Be32(&table[(size_t)i * 4]);
			total += _pageSizes[i];
		}
		if (total > end - tail)
			return S_FALSE;
		UInt64 pos = end - tail - total;
		for (UInt32 i = 0; i < numPages; i++)
		{
			_pageOffsets[i] = pos;
			pos += _pageSizes[i];
		}

		std::vector<Byte> raw(indexSize), index;
		RINOK(ReadAt(end - 16 - indexSize, raw.data(), raw.size()));
		RINOK(Decompress(raw, index));
		items.clear();
		if (index.size() < 8 || memcmp(index.data(), "CFS2.200", 8) != 0)
			return S_FALSE;
		size_t p = 8;
		if (!ReadDir(index, p, UString(), 0))
		{
			items.clear();
			return S_FALSE;
		}
		JoinChunks();
		archiveEnd = end;
		return S_OK;
	}

	static HRESULT Decompress(const std::vector<Byte>& raw, std::vector<Byte>& out)
	{
		out.clear();
		if (raw.empty())
			return S_OK;
		const Byte method = raw[0];
		const Byte* data = raw.data() + 1;
		const size_t size = raw.size() - 1;

		if (method == 0)
		{
			out.assign(data, data + size);
			return S_OK;
		}

		if (method == 1) // raw deflate
		{
			ByteVector v = {};
			size_t used = 0;
			const bool ok = zlib_decompress_deflate(data, size, &v, &used) == 0;
			if (ok && v.length)
				out.assign(v.data, v.data + v.length);
			free(v.data);
			return ok ? S_OK : S_FALSE;
		}

		if (method == 2) 
		{
			if (size < 4)
				return S_FALSE;
			BZ2ByteVector v = {};
			const bool ok = bzip2_decompress(data + 4, size - 4, &v) == 0 && v.length <= ((size_t)1 << 30);			if (ok && v.length)
				out.assign(v.data, v.data + v.length);
			free(v.data);
			return ok ? S_OK : S_FALSE;
		}

		if (method == 255) 
		{
			if (size < 13)
				return S_FALSE;
			UInt64 declared = 0;
			for (unsigned i = 0; i < 8; i++)
				declared |= (UInt64)data[5 + i] << (8 * i);
			const bool unknown = (declared == (UInt64)(Int64)-1);
			if (!unknown && declared > (1u << 30))
				return S_FALSE;

			out.resize(unknown ? (size_t)1 << 26 : (size_t)declared);
			if (!unknown && declared == 0)
				return S_OK;

			SizeT destLen = out.size();
			SizeT srcLen = size - 13;
			ELzmaStatus status;
			const SRes res = LzmaDecode(out.data(), &destLen, data + 13, &srcLen,
				data, LZMA_PROPS_SIZE, LZMA_FINISH_ANY, &status, &g_Alloc);

			const bool ok = res == SZ_OK && (unknown ?
				status == LZMA_STATUS_FINISHED_WITH_MARK : destLen == declared);
			out.resize(ok ? destLen : 0);
			return ok ? S_OK : S_FALSE;
		}

		return E_NOTIMPL;
	}

	static bool Read(const std::vector<Byte> &d, size_t &p, unsigned bytes, UInt64 &v)
	{
		if (d.size() - p < bytes)
			return false;
		v = 0;
		while (bytes--)
			v = (v << 8) | d[p++];
		return true;
	}

	bool ReadDir(const std::vector<Byte> &d, size_t &p, const UString &prefix, unsigned depth)
	{
		UInt64 count;
		if (depth > 64 || !Read(d, p, 4, count))
			return false;
		for (UInt64 i = 0; i < count; i++)
		{
			UInt64 len, mtime, numBlocks;
			if (!Read(d, p, 1, len) || d.size() - p < len + 1)
				return false;
			AString utf;
			utf.SetFrom((const char *)d.data() + p, (unsigned)len);
			p += (size_t)len + 1;
			UString name;
			ConvertUTF8ToUnicode(utf, name);
			name.Replace(L'/', L'_');
			name.Replace(L'\\', L'_');
			if (name.IsEmpty() || name == L"." || name == L"..")
				name = L"_";
			if (!Read(d, p, 8, mtime) || !Read(d, p, 4, numBlocks))
				return false;

			FileInfo item;
			item.path = prefix + name;
			item.mtime = mtime;
			item.isDir = (numBlocks == 0xFFFFFFFF);
			if (item.isDir)
			{
				const UString sub = item.path + L'/';
				items.push_back(item);
				if (!ReadDir(d, p, sub, depth + 1))
					return false;
				continue;
			}
			if (numBlocks > (d.size() - p) / 12)
				return false;
			for (UInt64 b = 0; b < numBlocks; b++)
			{
				UInt64 page, offset, size;
				Read(d, p, 4, page);
				Read(d, p, 4, offset);
				Read(d, p, 4, size);
				item.blocks.push_back({ (UInt32)page, (UInt32)offset, (UInt32)size });
				item.size += size;
			}
			items.push_back(item);
		}
		return true;
	}

	void JoinChunks()
	{
		const std::wstring mark = L"___bitrockBigFile";
		std::map<std::wstring, size_t> files;
		std::map<std::pair<std::wstring, unsigned long>, size_t> chunks;
		for (size_t i = 0; i < items.size(); i++)
		{
			if (items[i].isDir)
				continue;
			const std::wstring path(items[i].path.Ptr());
			const size_t m = path.rfind(mark);
			const size_t digits = m + mark.size();
			if (m != std::wstring::npos && digits < path.size() &&
				path.find_first_not_of(L"0123456789", digits) == std::wstring::npos)
				chunks[{ path.substr(0, m), wcstoul(path.c_str() + digits, NULL, 10) }] = i;
			else
				files[path] = i;
		}

		std::vector<bool> drop(items.size(), false);
		for (const auto &c : chunks)
		{
			const auto base = files.find(c.first.first);
			if (base == files.end())
				continue;
			FileInfo &dst = items[base->second];
			const FileInfo &src = items[c.second];
			dst.blocks.insert(dst.blocks.end(), src.blocks.begin(), src.blocks.end());
			dst.size += src.size;
			drop[c.second] = true;
		}
		size_t n = 0;
		for (size_t i = 0; i < items.size(); i++)
			if (!drop[i])
			{
				if (n != i)
					items[n] = items[i];
				n++;
			}
		items.resize(n);
	}
};
