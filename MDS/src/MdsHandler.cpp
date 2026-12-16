#define INITGUID
#include "Alloc.h"
#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "MyVector.h"
#include "LimitedStreams.h"
#include "PropVariant.h"
#include "ProgressUtils.h"
#include "RegisterArc.h"
#include "StreamUtils.h"
#include "StringConvert.h"
#include "IntToString.h"
#include "MdsFormats.h"
#include <cstring>
#include <vector>

static HRESULT ReadAt(IInStream* s, UInt64 off, void* buf, size_t size)
{
	RINOK(s->Seek((Int64)off, STREAM_SEEK_SET, NULL));
	return ReadStream_FALSE(s, buf, size);
}

static HRESULT ReadCString(IInStream* s, UInt64 off, bool wide, UString& res)
{
	Byte buf[512];
	memset(buf, 0, sizeof(buf));
	RINOK(s->Seek((Int64)off, STREAM_SEEK_SET, NULL));
	size_t n = sizeof(buf);
	RINOK(ReadStream(s, buf, &n));      

	res.Empty();
	if (wide)
	{
		for (unsigned i = 0; i < 256; i++)
		{
			wchar_t c = (wchar_t)(buf[i * 2] | (buf[i * 2 + 1] << 8));
			if (!c) break;
			res += c;
		}
	}
	else
	{
		AString a;
		for (unsigned i = 0; i < sizeof(buf) && buf[i]; i++)
			a += (char)buf[i];
		res = MultiByteToUnicodeString(a);
	}
	return S_OK;
}

static void AppendNum2(UString& s, UInt32 n)
{
	if (n < 10) s += L'0';
	wchar_t tmp[16];
	ConvertUInt32ToString(n, tmp);
	s += tmp;
}

struct CTrack
{
	UInt64  FileOffset;     // StartOffset in the MDF
	UInt32  Stride;         // full sector size in file (incl. subchannel)
	UInt32  NumSectors;
	UInt32  UserOffset;     // offset of exposed data inside a sector
	UInt32  UserSize;       // bytes exposed per sector
	unsigned StreamIndex;
	UString Name;

	UInt64 Size()     const { return (UInt64)NumSectors * UserSize; }
	UInt64 PackSize() const { return (UInt64)NumSectors * Stride; }
};

class CTrackInStream :
	public IInStream,
	public CMyUnknownImp
{
public:
	MY_UNKNOWN_IMP1(IInStream)

	STDMETHOD(Read)(void* data, UInt32 size, UInt32* processedSize) override;
	STDMETHOD(Seek)(Int64 offset, UInt32 seekOrigin, UInt64* newPosition) override;

	CTrackInStream(IInStream* base, const CTrack& t) :
		_base(base), _t(t), _size(t.Size()), _pos(0) {}

private:
	CMyComPtr<IInStream> _base;
	CTrack _t;
	UInt64 _size;
	UInt64 _pos;
};

STDMETHODIMP CTrackInStream::Read(void* data, UInt32 size, UInt32* processedSize)
{
	if (processedSize) *processedSize = 0;
	if (_pos >= _size || size == 0 || _t.UserSize == 0)
		return S_OK;
	if (size > _size - _pos)
		size = (UInt32)(_size - _pos);

	const bool contiguous = (_t.Stride == _t.UserSize && _t.UserOffset == 0);
	UInt32 done = 0;

	while (done < size)
	{
		const UInt64 sector = _pos / _t.UserSize;
		const UInt32 inSec  = (UInt32)(_pos % _t.UserSize);
		UInt32 chunk = _t.UserSize - inSec;
		if (contiguous || chunk > size - done)
			chunk = size - done;

		const UInt64 fileOff = _t.FileOffset + sector * _t.Stride + _t.UserOffset + inSec;
		RINOK(_base->Seek((Int64)fileOff, STREAM_SEEK_SET, NULL));

		size_t n = chunk;
		RINOK(ReadStream(_base, (Byte*)data + done, &n));
		done += (UInt32)n;
		_pos += n;
		if (n != chunk)
			break;
	}
	if (processedSize) *processedSize = done;
	return S_OK;
}

STDMETHODIMP CTrackInStream::Seek(Int64 offset, UInt32 seekOrigin, UInt64* newPosition)
{
	Int64 base;
	switch (seekOrigin)
	{
	case STREAM_SEEK_SET: base = 0; break;
	case STREAM_SEEK_CUR: base = (Int64)_pos; break;
	case STREAM_SEEK_END: base = (Int64)_size; break;
	default: return STG_E_INVALIDFUNCTION;
	}
	Int64 np = base + offset;
	if (np < 0)
		return HRESULT_WIN32_ERROR_NEGATIVE_SEEK;
	_pos = (UInt64)np;
	if (newPosition) *newPosition = _pos;
	return S_OK;
}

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
	HRESULT ParseSession(IInStream* mds, const MDSHeader& hdr, const MDSSessionBlock& sess,
		unsigned sessionNumber, const UString& baseName);
	int  GetMdfStream(const UString& name);
	void DetectLayout(CTrack& t, const MDSTrackBlock& tb);

	CMyComPtr<IArchiveOpenVolumeCallback> _volCallback;
	std::vector<UString> _mdfNames;
	std::vector<CMyComPtr<IInStream> > _mdfStreams;
	std::vector<CTrack> _tracks;
	UInt64 _mdsSize = 0;
	bool _multiSession = false;
};

int CHandler::GetMdfStream(const UString& name)
{
	for (size_t i = 0; i < _mdfNames.size(); i++)
		if (_mdfNames[i] == name)
			return _mdfStreams[i] ? (int)i : -1;

	CMyComPtr<IInStream> stream;
	HRESULT hr = _volCallback->GetStream(name, &stream);
	_mdfNames.push_back(name);
	if (hr != S_OK || !stream)
	{
		_mdfStreams.push_back(CMyComPtr<IInStream>());
		return -1;
	}
	_mdfStreams.push_back(stream);
	return (int)_mdfNames.size() - 1;
}

void CHandler::DetectLayout(CTrack& t, const MDSTrackBlock& tb)
{
	const UInt32 mainSize = t.Stride - (tb.SubchannelMode == 8 ? 96u : 0u);

	t.UserOffset = 0;
	t.UserSize = mainSize;

	if ((tb.Mode & 7) == kMdsModeAudio)
		return;                                   // raw PCM

	if (mainSize == 2048) return;                 // cooked
	if (mainSize == 2336) { t.UserOffset = 8; t.UserSize = 2048; return; }

	if (mainSize == 2352)
	{
		Byte h[24];
		if (ReadAt(_mdfStreams[t.StreamIndex], t.FileOffset, h, sizeof(h)) != S_OK)
			return;
		static const Byte sync[12] = { 0,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0 };
		if (memcmp(h, sync, 12) != 0)
			return;

		if (h[15] == 1)                           // MODE1
		{
			t.UserOffset = 16; t.UserSize = 2048;
		}
		else if (h[15] == 2)                      // MODE2 (XA)
		{
			t.UserOffset = 24;
			t.UserSize = (h[18] & 0x20) ? 2324 : 2048;   // Form2 : Form1
		}
	}
}

HRESULT CHandler::ParseSession(IInStream* mds, const MDSHeader& hdr, const MDSSessionBlock& sess,
	unsigned sessionNumber, const UString& baseName)
{
	const bool isDvd = (hdr.MediumType & 0x10) != 0;

	for (unsigned i = 0; i < sess.TotalBlockCount; i++)
	{
		MDSTrackBlock tb;
		if (ReadAt(mds, (UInt64)sess.TrackBlocksOffset + (UInt64)i * sizeof(tb), &tb, sizeof(tb)) != S_OK)
			return S_FALSE;

		if (!tb.ExtraOffset || !tb.FooterOffset)
			continue;
		if (tb.TrackNumber == 0 || tb.TrackNumber > 0x99)   // lead-in / lead-out
			continue;

		MDSTrackExtraBlock extra;
		if (isDvd)
		{
			extra.Pregap = 0;
			extra.Length = tb.ExtraOffset;                  // DVD: field holds length
		}
		else
		{
			if (ReadAt(mds, tb.ExtraOffset, &extra, sizeof(extra)) != S_OK)
				return S_FALSE;
			if (!extra.Length)
				continue;
		}

		MDSFooter footer;
		if (ReadAt(mds, tb.FooterOffset, &footer, sizeof(footer)) != S_OK)
			return S_FALSE;
		if (!footer.FilenameOffset)
			continue;

		UString fn;
		RINOK(ReadCString(mds, footer.FilenameOffset, footer.WidecharFilename != 0, fn));
		if (fn.IsEmpty())
			continue;

		int sep = -1;
		for (int k = (int)fn.Len() - 1; k >= 0; k--)
			if (fn[k] == L'/' || fn[k] == L'\\') { sep = k; break; }
		if (sep >= 0)
			fn = fn.Ptr(sep + 1);

		if (fn.Len() >= 2 && fn[0] == L'*' && fn[1] == L'.')
		{
			UString tmp = baseName;
			tmp += fn.Ptr(1);
			fn = tmp;
		}

		const int streamIndex = GetMdfStream(fn);
		if (streamIndex < 0)
			continue;                                       

		if (tb.SectorSize == 0)
			continue;

		CTrack t;
		t.FileOffset = tb.StartOffset;
		t.Stride = tb.SectorSize;
		t.NumSectors = extra.Length;
		t.StreamIndex = (unsigned)streamIndex;
		DetectLayout(t, tb);
		if (t.UserSize == 0)
			continue;

		if (_multiSession)
		{
			t.Name = L"Session";
			AppendNum2(t.Name, sessionNumber);
			t.Name += L"_";
		}
		t.Name += L"Track";
		AppendNum2(t.Name, tb.TrackNumber);
		t.Name += (t.UserSize == 2048) ? L".iso" : L".bin";

		_tracks.push_back(t);
	}
	return S_OK;
}

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /*maxCheckStartPosition*/,
	IArchiveOpenCallback* callback) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
	Close();

	if (!callback || !inStream)
		return S_FALSE;

	MDSHeader hdr;
	RINOK(ReadAt(inStream, 0, &hdr, sizeof(hdr)));
	if (memcmp(hdr.Signature, k_MdsSignature, sizeof(k_MdsSignature)) != 0)
		return S_FALSE;
	if (hdr.SessionCount == 0 || hdr.SessionCount > 99)
		return S_FALSE;

	RINOK(inStream->Seek(0, STREAM_SEEK_END, &_mdsSize));

	RINOK(callback->QueryInterface(IID_IArchiveOpenVolumeCallback, (void**)&_volCallback));
	if (!_volCallback)
		return S_FALSE;

	// Name of the MDS file -> base name used for "*.mdf"
	UString baseName;
	{
		NWindows::NCOM::CPropVariant prop;
		RINOK(_volCallback->GetProperty(kpidName, &prop));
		if (prop.vt != VT_BSTR)
			return S_FALSE;
		baseName = prop.bstrVal;
		int dot = -1;
		for (int k = (int)baseName.Len() - 1; k >= 0; k--)
			if (baseName[k] == L'.') { dot = k; break; }
		if (dot >= 0)
			baseName.DeleteFrom((unsigned)dot);
	}

	_multiSession = hdr.SessionCount > 1;

	for (unsigned i = 0; i < hdr.SessionCount; i++)
	{
		MDSSessionBlock sess;
		if (ReadAt(inStream, (UInt64)hdr.SessionsBlocksOffset + (UInt64)i * sizeof(sess),
			&sess, sizeof(sess)) != S_OK)
			break;
		HRESULT hr = ParseSession(inStream, hdr, sess, i + 1, baseName);
		if (hr != S_OK && hr != S_FALSE)
			return hr;
	}

	if (_tracks.empty())
	{
		Close();
		return S_FALSE;
	}
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
{
	_volCallback.Release();
	_mdfNames.clear();
	_mdfStreams.clear();
	_tracks.clear();
	_mdsSize = 0;
	_multiSession = false;
	return S_OK;
}

STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
{
	*numItems = (UInt32)_tracks.size();
	return S_OK;
}

static constexpr const PROPID kProps[] =
{
	kpidPath,
	kpidSize,
	kpidPackSize
};

static constexpr const PROPID kArcProps[] =
{
	kpidPhySize
};

IMP_IInArchive_Props
IMP_IInArchive_ArcProps

STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
	NWindows::NCOM::CPropVariant prop;
	switch (propID)
	{
	case kpidPhySize: prop = _mdsSize; break;
	}
	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
	if (index >= _tracks.size())
		return E_INVALIDARG;

	const CTrack& t = _tracks[index];
	NWindows::NCOM::CPropVariant prop;

	switch (propID)
	{
	case kpidPath:     prop = t.Name; break;
	case kpidSize:     prop = t.Size(); break;
	case kpidPackSize: prop = t.PackSize(); break;
	}
	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode,
	IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
	const bool allFilesMode = (numItems == (UInt32)(Int32)-1);
	if (allFilesMode)
		numItems = (UInt32)_tracks.size();
	if (numItems == 0)
		return S_OK;

	UInt64 totalSize = 0;
	for (UInt32 i = 0; i < numItems; i++)
		totalSize += _tracks[allFilesMode ? i : indices[i]].Size();
	RINOK(extractCallback->SetTotal(totalSize));

	CMyComPtr<CLocalProgress> progress = new CLocalProgress;
	progress->Init(extractCallback, false);

	const Int32 askMode = testMode ?
		NArchive::NExtract::NAskMode::kTest :
		NArchive::NExtract::NAskMode::kExtract;

	std::vector<Byte> buf(1 << 18);
	UInt64 done = 0;

	for (UInt32 i = 0; i < numItems; i++)
	{
		progress->InSize = progress->OutSize = done;
		RINOK(progress->SetCur());

		const UInt32 index = allFilesMode ? i : indices[i];
		const CTrack& t = _tracks[index];

		CMyComPtr<ISequentialOutStream> realOutStream;
		RINOK(extractCallback->GetStream(index, &realOutStream, askMode));

		if (!testMode && !realOutStream)
		{
			done += t.Size();
			continue;
		}
		RINOK(extractCallback->PrepareOperation(askMode));

		CMyComPtr<ISequentialInStream> in;
		RINOK(GetStream(index, &in));

		Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
		UInt64 copied = 0;
		const UInt64 size = t.Size();

		while (copied < size)
		{
			UInt32 want = (UInt32)buf.size();
			if (want > size - copied)
				want = (UInt32)(size - copied);

			UInt32 got = 0;
			HRESULT hr = in->Read(buf.data(), want, &got);
			if (hr != S_OK)
			{
				opRes = NArchive::NExtract::NOperationResult::kDataError;
				break;
			}
			if (got == 0)
			{
				opRes = NArchive::NExtract::NOperationResult::kUnexpectedEnd;
				break;
			}
			if (realOutStream)
			{
				hr = WriteStream(realOutStream, buf.data(), got);
				if (hr != S_OK)
					return hr;
			}
			copied += got;
			progress->InSize = progress->OutSize = done + copied;
			RINOK(progress->SetCur());
		}

		done += size;
		realOutStream.Release();
		RINOK(extractCallback->SetOperationResult(opRes));
	}
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::GetStream(UInt32 index, ISequentialInStream** stream)
{
	*stream = nullptr;
	if (index >= _tracks.size())
		return E_INVALIDARG;

	const CTrack& t = _tracks[index];
	if (t.StreamIndex >= _mdfStreams.size() || !_mdfStreams[t.StreamIndex])
		return S_FALSE;

	CMyComPtr<ISequentialInStream> s = new CTrackInStream(_mdfStreams[t.StreamIndex], t);
	*stream = s.Detach();
	return S_OK;
}

API_FUNC_IsArc IsArc_Mds(const Byte* p, size_t size)
{
	if (size < sizeof(k_MdsSignature))
		return k_IsArc_Res_NEED_MORE;
	if (memcmp(p, k_MdsSignature, sizeof(k_MdsSignature)) != 0)
		return k_IsArc_Res_NO;
	return k_IsArc_Res_YES;
}

REGISTER_ARC_I(
	"MDS", "mds", 0, 0xAC,
	k_MdsSignature,
	0,
	NArcInfoFlags::kStartOpen | NArcInfoFlags::kPureStartOpen,
	IsArc_Mds,
	0
)
