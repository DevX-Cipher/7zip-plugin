#define INITGUID
#include "ComTry.h"
#include "PropVariant.h"
#include "ProgressUtils.h"
#include "RegisterArc.h"
#include "IArchive.h"

#include "BitRockInstallerHandler.h"

class CMemInStream :
	public IInStream,
	public CMyUnknownImp
{
public:
	std::vector<Byte> data;
	UInt64 pos = 0;

	MY_UNKNOWN_IMP2(ISequentialInStream, IInStream)

		STDMETHOD(Read)(void* buf, UInt32 size, UInt32* processedSize) override
	{
		UInt32 n = 0;
		if (pos < data.size())
			n = (UInt32)(std::min<UInt64>)(size, data.size() - pos);
		if (n)
			memcpy(buf, data.data() + (size_t)pos, n);
		pos += n;
		if (processedSize)
			*processedSize = n;
		return S_OK;
	}

	STDMETHOD(Seek)(Int64 offset, UInt32 seekOrigin, UInt64* newPosition) override
	{
		switch (seekOrigin)
		{
		case STREAM_SEEK_SET: break;
		case STREAM_SEEK_CUR: offset += pos; break;
		case STREAM_SEEK_END: offset += data.size(); break;
		default: return STG_E_INVALIDFUNCTION;
		}
		if (offset < 0)
			return E_INVALIDARG;
		pos = (UInt64)offset;
		if (newPosition)
			*newPosition = pos;
		return S_OK;
	}
};

class CVectorOutStream :
	public ISequentialOutStream,
	public CMyUnknownImp
{
public:
	std::vector<Byte>* data = NULL;

	MY_UNKNOWN_IMP1(ISequentialOutStream)

		STDMETHOD(Write)(const void* buf, UInt32 size, UInt32* processedSize) override
	{
		const Byte* p = (const Byte*)buf;
		data->insert(data->end(), p, p + size);
		if (processedSize)
			*processedSize = size;
		return S_OK;
	}
};

namespace NArchive {
	namespace NBitRock {

		class CHandler :
			public IInArchive,
			public IInArchiveGetStream,
			public CMyUnknownImp
		{
		public:
			MY_UNKNOWN_IMP2(IInArchive, IInArchiveGetStream)
				INTERFACE_IInArchive(override)
				STDMETHOD(GetStream)(UInt32 index, ISequentialInStream** stream) override;

		private:
			BitRockInstallerHandler bitRock;

			HRESULT WriteItem(const BitRockInstallerHandler::FileInfo& item,
				ISequentialOutStream* out, CLocalProgress* progress, UInt64 done);
		};

		static const Byte kProps[] =
		{
			kpidPath,
			kpidIsDir,
			kpidSize,
			kpidMTime
		};

		static const Byte kArcProps[] =
		{
			kpidPhySize
		};

		IMP_IInArchive_Props
			IMP_IInArchive_ArcProps

			STDMETHODIMP CHandler::Open(IInStream* stream, const UInt64*, IArchiveOpenCallback*)
		{
			COM_TRY_BEGIN
				const HRESULT res = bitRock.Open(stream);
			if (res != S_OK)
				Close();
			return res;
			COM_TRY_END
		}

		STDMETHODIMP CHandler::Close()
		{
			bitRock.Clear();
			return S_OK;
		}

		STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems)
		{
			*numItems = (UInt32)bitRock.items.size();
			return S_OK;
		}

		STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value)
		{
			COM_TRY_BEGIN
				NWindows::NCOM::CPropVariant prop;
			if (propID == kpidPhySize)
				prop = bitRock.archiveEnd;
			prop.Detach(value);
			return S_OK;
			COM_TRY_END
		}

		STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value)
		{
			COM_TRY_BEGIN
				if (index >= bitRock.items.size())
					return E_INVALIDARG;
			const BitRockInstallerHandler::FileInfo& item = bitRock.items[index];
			NWindows::NCOM::CPropVariant prop;
			switch (propID)
			{
			case kpidPath:
			{
				UString path = item.path;
				path.Replace(L'/', WCHAR_PATH_SEPARATOR);
				prop = path;
				break;
			}
			case kpidIsDir: prop = item.isDir; break;
			case kpidSize: prop = item.size; break;
			case kpidMTime:
				if (item.mtime != 0 && item.mtime < ((UInt64)1 << 38))
				{
					const UInt64 t = (item.mtime + 11644473600ULL) * 10000000;
					FILETIME ft;
					ft.dwLowDateTime = (DWORD)t;
					ft.dwHighDateTime = (DWORD)(t >> 32);
					prop = ft;
				}
				break;
			}
			prop.Detach(value);
			return S_OK;
			COM_TRY_END
		}

		HRESULT CHandler::WriteItem(const BitRockInstallerHandler::FileInfo& item,
			ISequentialOutStream* out, CLocalProgress* progress, UInt64 done)
		{
			for (const auto& block : item.blocks)
			{
				const std::vector<Byte>* page = NULL;
				RINOK(bitRock.GetPage(block.page, page));
				if ((UInt64)block.offset + block.size > page->size())
					return S_FALSE;
				if (out && block.size != 0)
				{
					RINOK(WriteStream(out, page->data() + block.offset, block.size));
				}
				done += block.size;
				if (progress)
				{
					progress->InSize = progress->OutSize = done;
					RINOK(progress->SetCur());
				}
			}
			return S_OK;
		}

		STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems,
			Int32 testMode, IArchiveExtractCallback* extractCallback)
		{
			COM_TRY_BEGIN
				const bool allFilesMode = (numItems == (UInt32)(Int32)-1);
			if (allFilesMode)
				numItems = (UInt32)bitRock.items.size();
			if (numItems == 0)
				return S_OK;

			UInt64 total = 0;
			for (UInt32 i = 0; i < numItems; i++)
				total += bitRock.items[allFilesMode ? i : indices[i]].size;
			RINOK(extractCallback->SetTotal(total));

			CLocalProgress* progressSpec = new CLocalProgress;
			CMyComPtr<ICompressProgressInfo> progress = progressSpec;
			progressSpec->Init(extractCallback, false);

			const Int32 askMode = testMode ?
				NExtract::NAskMode::kTest : NExtract::NAskMode::kExtract;
			UInt64 done = 0;

			for (UInt32 i = 0; i < numItems; i++)
			{
				const UInt32 index = allFilesMode ? i : indices[i];
				const BitRockInstallerHandler::FileInfo& item = bitRock.items[index];
				progressSpec->InSize = progressSpec->OutSize = done;
				RINOK(progressSpec->SetCur());

				CMyComPtr<ISequentialOutStream> out;
				RINOK(extractCallback->GetStream(index, &out, askMode));
				const UInt64 before = done;
				done += item.size;

				if (item.isDir)
				{
					RINOK(extractCallback->PrepareOperation(askMode));
					RINOK(extractCallback->SetOperationResult(NExtract::NOperationResult::kOK));
					continue;
				}
				if (!testMode && !out)
					continue;
				RINOK(extractCallback->PrepareOperation(askMode));

				const HRESULT res = WriteItem(item, out, progressSpec, before);
				Int32 opRes = NExtract::NOperationResult::kOK;
				if (res == S_FALSE)
					opRes = NExtract::NOperationResult::kDataError;
				else if (res == E_NOTIMPL)
					opRes = NExtract::NOperationResult::kUnsupportedMethod;
				else if (res != S_OK)
					return res;

				out.Release();
				RINOK(extractCallback->SetOperationResult(opRes));
			}
			return S_OK;
			COM_TRY_END
		}

		STDMETHODIMP CHandler::GetStream(UInt32 index, ISequentialInStream** stream)
		{
			COM_TRY_BEGIN
				* stream = NULL;
			if (index >= bitRock.items.size())
				return E_INVALIDARG;
			const BitRockInstallerHandler::FileInfo& item = bitRock.items[index];
			if (item.isDir || item.size > (1u << 30))
				return S_FALSE;

			CMemInStream* inSpec = new CMemInStream;
			CMyComPtr<IInStream> in = inSpec;
			inSpec->data.reserve((size_t)item.size);

			CVectorOutStream* outSpec = new CVectorOutStream;
			CMyComPtr<ISequentialOutStream> out = outSpec;
			outSpec->data = &inSpec->data;
			RINOK(WriteItem(item, out, NULL, 0));

			*stream = in.Detach();
			return S_OK;
			COM_TRY_END
		}

		static const Byte k_Signature[] = { 'M', 'Z' };

		API_FUNC_IsArc IsArc_BitRock(const Byte* p, size_t size)
		{
			if (size < 2)
				return k_IsArc_Res_NEED_MORE;
			if (p[0] != 'M' || p[1] != 'Z')
				return k_IsArc_Res_NO;
			return k_IsArc_Res_YES;
		}

		REGISTER_ARC_I(
			"BitRock", "exe", 0, 0xAD,
			k_Signature,
			0,
			NArcInfoFlags::kPureStartOpen,
			IsArc_BitRock,
			0)
	}
}