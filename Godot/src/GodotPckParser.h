#pragma once

#include <cstring>
#include <string>
#include <vector>

class GodotPckParser
{
public:
	struct FileInfo
	{
		std::string path;       // UTF-8, as stored in the pack
		UInt64 position = 0;    // absolute offset in the input stream
		UInt64 size = 0;
		UInt32 flags = 0;

		bool IsEncrypted() const { return (flags & kFileEncrypted) != 0; }
	};

	std::vector<FileInfo> items;
	UInt64 archiveSize = 0;   // end of the last byte used by the pack
	UInt64 headersSize = 0;

	void Clear()
	{
		items.clear();
		archiveSize = headersSize = 0;
	}

	// S_FALSE: not a pack, damaged index, or an unsupported variant.
	HRESULT Open(IInStream* stream)
	{
		Clear();
		RINOK(stream->Seek(0, STREAM_SEEK_END, &_fileSize));

		UInt64 start = 0;
		RINOK(FindPack(stream, start));

		UInt64 pos = start + 4;
		UInt32 version, unused;
		RINOK(Read32(stream, pos, version));
		if (version < 1 || version > 4)
			return S_FALSE;
		for (int i = 0; i < 3; i++)   // engine major, minor, patch
			RINOK(Read32(stream, pos, unused));

		UInt32 packFlags = 0;
		UInt64 fileBase = 0;
		UInt64 dirOffset = 0;
		if (version >= 2)
		{
			RINOK(Read32(stream, pos, packFlags));
			RINOK(Read64(stream, pos, fileBase));
		}
		// Encrypted index needs the game's key; sparse bundles keep data elsewhere.
		if (packFlags & (kDirEncrypted | kSparseBundle))
			return S_FALSE;

		if (version >= 3)
			RINOK(Read64(stream, pos, dirOffset));
		pos += 16 * 4;   // reserved
		const UInt64 headerLen = pos - start;
		if (version >= 3)
		{
			if (dirOffset > _fileSize - start)
				return S_FALSE;
			pos = start + dirOffset;
		}
		const UInt64 dirStart = pos;

		if (version >= 3 || (packFlags & kRelFileBase))
			fileBase += start;

		UInt32 count;
		RINOK(Read32(stream, pos, count));
		// Each entry takes at least 32 bytes, which bounds a bogus count.
		if (count > _fileSize / 32)
			return S_FALSE;

		for (UInt32 i = 0; i < count; i++)
		{
			UInt32 pathLen;
			RINOK(Read32(stream, pos, pathLen));
			if (pathLen == 0 || pathLen > 4096)
				return S_FALSE;

			std::string path(pathLen, '\0');
			RINOK(ReadAt(stream, pos, &path[0], pathLen));
			path.resize(std::strlen(path.c_str()));   // drop NUL padding

			FileInfo item;
			UInt64 offset;
			Byte md5[16];
			RINOK(Read64(stream, pos, offset));
			RINOK(Read64(stream, pos, item.size));
			RINOK(ReadAt(stream, pos, md5, sizeof(md5)));
			if (version >= 2)
				RINOK(Read32(stream, pos, item.flags));

			if (item.flags & kFileRemoval)
				continue;

			// V1 offsets are already absolute.
			item.position = (version == 1) ? offset : fileBase + offset;
			item.path = path;

			const UInt64 end = item.position + item.size;
			if (InFile(item) && end > archiveSize)
				archiveSize = end;
			items.push_back(item);
		}

		if (pos > archiveSize)
			archiveSize = pos;
		headersSize = headerLen + (pos - dirStart);
		// Embedded packs may end with a u64 size + "GDPC" footer.
		if (start != 0 && HasMagic(stream, _fileSize - 4))
			archiveSize = _fileSize;
		return S_OK;
	}

	bool InFile(const FileInfo& item) const
	{
		return item.position <= _fileSize && item.size <= _fileSize - item.position;
	}

private:
	static const UInt32 kMagic = 0x43504447;   // "GDPC"
	static const UInt32 kDirEncrypted = 1 << 0;
	static const UInt32 kRelFileBase = 1 << 1;
	static const UInt32 kSparseBundle = 1 << 2;
	static const UInt32 kFileEncrypted = 1 << 0;
	static const UInt32 kFileRemoval = 1 << 1;

	UInt64 _fileSize = 0;

	HRESULT ReadAt(IInStream* stream, UInt64& pos, void* data, size_t size)
	{
		if (pos > _fileSize || size > _fileSize - pos)
			return S_FALSE;
		RINOK(stream->Seek((Int64)pos, STREAM_SEEK_SET, nullptr));
		RINOK(ReadStream_FALSE(stream, data, size));
		pos += size;
		return S_OK;
	}

	// PCK is little-endian, as are the Windows targets this is built for.
	HRESULT Read32(IInStream* s, UInt64& pos, UInt32& v) { return ReadAt(s, pos, &v, 4); }
	HRESULT Read64(IInStream* s, UInt64& pos, UInt64& v) { return ReadAt(s, pos, &v, 8); }

	bool HasMagic(IInStream* stream, UInt64 pos)
	{
		UInt32 magic = 0;
		return Read32(stream, pos, magic) == S_OK && magic == kMagic;
	}

	// Standalone .pck, PE "pck" section, or pack appended with a size + magic footer.
	HRESULT FindPack(IInStream* stream, UInt64& start)
	{
		start = 0;
		if (HasMagic(stream, 0))
			return S_OK;

		UInt64 pos = 0;
		Byte mz[2];
		RINOK(ReadAt(stream, pos, mz, 2));
		if (mz[0] != 'M' || mz[1] != 'Z')
			return S_FALSE;

		UInt32 peOffset = 0, peSig = 0;
		pos = 0x3C;
		RINOK(Read32(stream, pos, peOffset));
		pos = peOffset;
		if (Read32(stream, pos, peSig) == S_OK && peSig == 0x00004550)
		{
			Byte coff[20];
			RINOK(ReadAt(stream, pos, coff, sizeof(coff)));
			const unsigned numSections = coff[2] | (coff[3] << 8);
			const unsigned optSize = coff[16] | (coff[17] << 8);
			pos += optSize;
			for (unsigned i = 0; i < numSections; i++)
			{
				Byte sec[40];
				RINOK(ReadAt(stream, pos, sec, sizeof(sec)));
				if (std::memcmp(sec, "pck\0", 4) != 0 && std::memcmp(sec, ".pck", 4) != 0)
					continue;
				UInt32 rawPtr;
				std::memcpy(&rawPtr, sec + 20, 4);
				if (HasMagic(stream, rawPtr))
				{
					start = rawPtr;
					return S_OK;
				}
			}
		}

		if (_fileSize < 12 || !HasMagic(stream, _fileSize - 4))
			return S_FALSE;
		UInt64 packSize = 0;
		pos = _fileSize - 12;
		RINOK(Read64(stream, pos, packSize));
		if (packSize > _fileSize - 12 || !HasMagic(stream, _fileSize - 12 - packSize))
			return S_FALSE;
		start = _fileSize - 12 - packSize;
		return S_OK;
	}
};
