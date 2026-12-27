#define INITGUID
#include "Alloc.h"
#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "MyVector.h"
#include "CopyCoder.h"
#include "LimitedStreams.h"
#include "PropVariant.h"
#include "ProgressUtils.h"
#include "RegisterArc.h"
#include "StringConvert.h"

#include <cstdarg>
#include <cstring>
#include <string>
#include <vector>
#include <cstdio>
#ifdef _DEBUG
#include <shlobj.h>
#pragma comment(lib, "shell32.lib")

static void Log(const char* format, ...)
{
	FILE* file = nullptr;
	wchar_t path[MAX_PATH + 32];
	if (FAILED(SHGetFolderPathW(nullptr, CSIDL_DESKTOPDIRECTORY, nullptr, SHGFP_TYPE_CURRENT, path)))
		return;
	wcscat_s(path, L"\\godot_handler.log");
	if (_wfopen_s(&file, path, L"a") != 0)
		return;
	SYSTEMTIME t;
	GetLocalTime(&t);
	fprintf(file, "[%02d:%02d:%02d] ", t.wHour, t.wMinute, t.wSecond);
	va_list args;
	va_start(args, format);
	vfprintf(file, format, args);
	va_end(args);
	fputc('\n', file);
	fclose(file);
}
#else
#define Log(...) ((void)0)
#endif

class GodotPckParser
{
public:
	struct FileInfo
	{
		std::string path;       
		UInt64 position = 0;    
		UInt64 size = 0;
		UInt32 flags = 0;

		bool IsEncrypted() const { return (flags & kFileEncrypted) != 0; }
	};

	std::vector<FileInfo> items;
	UInt64 archiveSize = 0;   
	UInt64 headersSize = 0;

	void Clear()
	{
		items.clear();
		archiveSize = headersSize = 0;
	}

	HRESULT Open(IInStream* stream)
	{
		Clear();
		RINOK(stream->Seek(0, STREAM_SEEK_END, &_fileSize));

		Log("Open: file size %llu", (unsigned long long)_fileSize);

		UInt64 start = 0;
		const HRESULT found = FindPack(stream, start);
		if (found != S_OK)
		{
			Log("Open: no Godot pack found (0x%08X)", (unsigned)found);
			return found;
		}
		Log("Open: pack starts at %llu", (unsigned long long)start);

		UInt64 pos = start + 4;
		UInt32 version, unused;
		RINOK(Read32(stream, pos, version));
		if (version < 1 || version > 4)
		{
			Log("Open: unsupported pack version %u", (unsigned)version);
			return S_FALSE;
		}
		for (int i = 0; i < 3; i++)   
			RINOK(Read32(stream, pos, unused));

		UInt32 packFlags = 0;
		UInt64 fileBase = 0;
		UInt64 dirOffset = 0;
		if (version >= 2)
		{
			RINOK(Read32(stream, pos, packFlags));
			RINOK(Read64(stream, pos, fileBase));
		}

		if (packFlags & (kDirEncrypted | kSparseBundle))
		{
			Log("Open: encrypted directory or sparse bundle, flags 0x%X", (unsigned)packFlags);
			return S_FALSE;
		}

		if (version >= 3)
			RINOK(Read64(stream, pos, dirOffset));
		pos += 16 * 4;   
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
		Log("Open: version %u, flags 0x%X, %u entries", (unsigned)version, (unsigned)packFlags, (unsigned)count);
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
			path.resize(std::strlen(path.c_str()));  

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
		if (start != 0 && HasMagic(stream, _fileSize - 4))
			archiveSize = _fileSize;
		return S_OK;
	}

	bool InFile(const FileInfo& item) const
	{
		return item.position <= _fileSize && item.size <= _fileSize - item.position;
	}

private:
	static const UInt32 kMagic = 0x43504447;   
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
		Byte* dest = static_cast<Byte*>(data);
		for (size_t done = 0; done < size;)
		{
			UInt32 processed = 0;
			RINOK(stream->Read(dest + done, static_cast<UInt32>(size - done), &processed));
			if (processed == 0)
				return S_FALSE;
			done += processed;
		}
		pos += size;
		return S_OK;
	}

	HRESULT Read32(IInStream* s, UInt64& pos, UInt32& v) { return ReadAt(s, pos, &v, 4); }
	HRESULT Read64(IInStream* s, UInt64& pos, UInt64& v) { return ReadAt(s, pos, &v, 8); }

	bool HasMagic(IInStream* stream, UInt64 pos)
	{
		UInt32 magic = 0;
		return Read32(stream, pos, magic) == S_OK && magic == kMagic;
	}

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

class CHandler :
	public IInArchive,
	public IInArchiveGetStream,
	public CMyUnknownImp
{
public:
	CHandler() {}

	MY_UNKNOWN_IMP2(IInArchive, IInArchiveGetStream)
		INTERFACE_IInArchive(override)

		STDMETHOD(GetStream)(UInt32 index, ISequentialInStream** stream) override;

private:
	GodotPckParser parser;
	CMyComPtr<IInStream> mainStream;
};

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /* maxCheckStartPosition */, IArchiveOpenCallback* /* callback */) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		Close();
	const HRESULT res = parser.Open(inStream);
	Log("Open: result 0x%08X, %u items", (unsigned)res, (unsigned)parser.items.size());
	if (res != S_OK)
	{
		parser.Clear();
		return res;
	}
	mainStream = inStream;
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
{
	mainStream.Release();
	parser.Clear();
	return S_OK;
}

STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
{
	*numItems = static_cast<UInt32>(parser.items.size());
	return S_OK;
}

static constexpr const PROPID kProps[] =
{
	kpidPath,
	kpidSize,
	kpidPackSize,
	kpidEncrypted
};

static constexpr const PROPID kArcProps[] =
{
	kpidHeadersSize
};

IMP_IInArchive_Props
IMP_IInArchive_ArcProps

STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		NWindows::NCOM::CPropVariant prop;
	switch (propID)
	{
	case kpidPhySize: prop = parser.archiveSize; break;
	case kpidHeadersSize: prop = parser.headersSize; break;
	}
	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		if (index >= parser.items.size())
			return E_INVALIDARG;

	const GodotPckParser::FileInfo& item = parser.items[index];
	NWindows::NCOM::CPropVariant prop;

	switch (propID)
	{
	case kpidPath:
	{
		std::string path = item.path;
		if (path.compare(0, 6, "res://") == 0)
			path.erase(0, 6);
		else if (path.compare(0, 7, "user://") == 0)
			path.replace(0, 7, "user/");

		UString wide;
		const int len = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
		if (len > 1)
		{
			std::vector<wchar_t> buffer(len);
			MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, buffer.data(), len);
			wide = buffer.data();
		}
		wide.Replace(L'/', WCHAR_PATH_SEPARATOR);
		if (wide.IsEmpty())
			wide = L"unnamed.bin";
		prop = wide;
		break;
	}
	case kpidSize:
	case kpidPackSize:
		prop = item.size;
		break;
	case kpidEncrypted:
		prop = item.IsEncrypted();
		break;
	}

	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		const bool allFilesMode = (numItems == (UInt32)(Int32)-1);
	if (allFilesMode)
		numItems = static_cast<UInt32>(parser.items.size());
	if (numItems == 0)
		return S_OK;

	UInt64 totalExtractSize = 0;
	for (UInt32 i = 0; i < numItems; i++)
		totalExtractSize += parser.items[allFilesMode ? i : indices[i]].size;
	RINOK(extractCallback->SetTotal(totalExtractSize));

	std::vector<Byte> buffer(1 << 20);

	CLocalProgress* progressSpec = new CLocalProgress;
	CMyComPtr<ICompressProgressInfo> progress = progressSpec;
	progressSpec->Init(extractCallback, false);

	UInt64 currentTotalSize = 0;

	for (UInt32 i = 0; i < numItems; i++)
	{
		progressSpec->InSize = progressSpec->OutSize = currentTotalSize;
		RINOK(progressSpec->SetCur());

		const UInt32 index = allFilesMode ? i : indices[i];
		const GodotPckParser::FileInfo& item = parser.items[index];
		currentTotalSize += item.size;

		const Int32 askMode = testMode ?
			NArchive::NExtract::NAskMode::kTest :
			NArchive::NExtract::NAskMode::kExtract;

		CMyComPtr<ISequentialOutStream> outStream;
		RINOK(extractCallback->GetStream(index, &outStream, askMode));
		if (!testMode && !outStream)
			continue;
		RINOK(extractCallback->PrepareOperation(askMode));

		Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
		if (item.IsEncrypted())
			opRes = NArchive::NExtract::NOperationResult::kUnsupportedMethod;
		else if (!parser.InFile(item))
			opRes = NArchive::NExtract::NOperationResult::kUnexpectedEnd;
		else
		{
			RINOK(mainStream->Seek((Int64)item.position, STREAM_SEEK_SET, nullptr));
			for (UInt64 remaining = item.size; remaining != 0;)
			{
				const UInt32 chunk = static_cast<UInt32>(remaining < buffer.size() ? remaining : buffer.size());
				UInt32 processed = 0;
				RINOK(mainStream->Read(buffer.data(), chunk, &processed));
				if (processed == 0)
				{
					opRes = NArchive::NExtract::NOperationResult::kDataError;
					break;
				}
				for (UInt32 written = 0; outStream && written < processed;)
				{
					UInt32 n = 0;
					RINOK(outStream->Write(buffer.data() + written, processed - written, &n));
					if (n == 0)
						return E_FAIL;
					written += n;
				}
				remaining -= processed;
				progressSpec->InSize = progressSpec->OutSize = currentTotalSize - remaining;
				RINOK(progressSpec->SetCur());
			}
		}

		if (opRes != NArchive::NExtract::NOperationResult::kOK)
			Log("Extract: %s failed, result %d", item.path.c_str(), (int)opRes);

		outStream.Release();
		RINOK(extractCallback->SetOperationResult(opRes));
	}

	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::GetStream(UInt32 index, ISequentialInStream** stream)
{
	COM_TRY_BEGIN
		* stream = nullptr;
	if (index >= parser.items.size())
		return E_INVALIDARG;

	const GodotPckParser::FileInfo& item = parser.items[index];
	if (item.IsEncrypted() || !parser.InFile(item))
		return S_FALSE;

	CLimitedInStream* limitedSpec = new CLimitedInStream;
	CMyComPtr<ISequentialInStream> limited = limitedSpec;
	limitedSpec->SetStream(mainStream);
	RINOK(limitedSpec->InitAndSeek(item.position, item.size));

	*stream = limited.Detach();
	return S_OK;
	COM_TRY_END
}

static constexpr const Byte k_Signature[] = {
	4, 'G', 'D', 'P', 'C',
	2, 'M', 'Z'
};

API_FUNC_IsArc IsArc_Godot(const Byte* p, size_t size)
{
	if (size < 4)
		return k_IsArc_Res_NEED_MORE;
	Log("IsArc: first bytes %02X %02X %02X %02X", p[0], p[1], p[2], p[3]);
	if (memcmp(p, "GDPC", 4) == 0 || (p[0] == 'M' && p[1] == 'Z'))
		return k_IsArc_Res_YES;
	return k_IsArc_Res_NO;
}

REGISTER_ARC_I(
	"Godot", "pck exe", 0, 0xAC,
	k_Signature,
	0,
	NArcInfoFlags::kMultiSignature,
	IsArc_Godot,
	0
)