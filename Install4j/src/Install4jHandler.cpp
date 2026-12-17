#define INITGUID
#include "Alloc.h"
#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "ICoder.h"
#include "MyVector.h"
#include "PropVariant.h"
#include "RegisterArc.h"
#include "StreamUtils.h"
#include "StringConvert.h"
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>

namespace {

	const Byte kMagic[4] = { 0xD5, 0x13, 0xE4, 0xE8 };
	const Byte kXorKey = 0x88;
	const size_t kWindow = 8 << 20;   

	struct Item {
		std::string name;
		std::vector<Byte> data;   
		UInt64 off = 0;           
		UInt64 size = 0;
		bool lazy = false;
	};

	static UInt64 ItemSize(const Item& it) {
		return it.lazy ? it.size : (UInt64)it.data.size();
	}

	static UInt32 Rd32(const Byte* p) {
		return (UInt32)p[0] | ((UInt32)p[1] << 8) | ((UInt32)p[2] << 16) | ((UInt32)p[3] << 24);
	}

	static void Append(std::vector<Byte>& v, const std::string& s) {
		v.insert(v.end(), s.begin(), s.end());
	}

	static bool ParseAt(IInStream* stream, UInt64 base, std::vector<Item>& out)
	{
		if (stream->Seek((Int64)base, STREAM_SEEK_SET, nullptr) != S_OK)
			return false;

		std::vector<Byte> win(kWindow);
		size_t got = kWindow;
		if (ReadStream(stream, win.data(), &got) != S_OK || got < 0x20)
			return false;
		win.resize(got);

		const size_t n = win.size();
		UInt32 count = Rd32(&win[0x14]);
		if (count == 0 || count > 2000)
			return false;

		size_t pos = 0x18;
		std::string params, bundled;
		std::vector<std::string> names;
		char line[64];

		for (UInt32 i = 0; i < count; i++) {
			if (pos + 8 > n) return false;
			UInt32 key = Rd32(&win[pos]);
			UInt32 size = Rd32(&win[pos + 4]);
			pos += 8;
			if (size > n - pos) return false;

			std::string val((const char*)&win[pos], size);
			if (key == 0x07D3) {
				bundled.clear();
				names.clear();
				std::string cur;
				for (size_t k = 0; k < val.size(); k++) {
					char c = val[k];
					if (c == ';') {
						if (!cur.empty()) { bundled += cur + "\r\n"; names.push_back(cur); }
						cur.clear();
					}
					else cur += c;
				}
				if (!cur.empty()) { bundled += cur + "\r\n"; names.push_back(cur); }
			}
			std::snprintf(line, sizeof line, "0x%04x len=%-5u ", (unsigned)key, (unsigned)size);
			params += line;
			params += (size > 200 ? val.substr(0, 200) + "..." : val);
			params += "\r\n";
			pos += size;
		}

		if (pos + 4 > n) return false;
		UInt32 msgCount = Rd32(&win[pos]);
		pos += 4;
		if (msgCount > 10000) return false;
		for (UInt32 i = 0; i < msgCount; i++) {
			if (pos + 8 > n) return false;
			UInt32 size = Rd32(&win[pos + 4]);
			pos += 8;
			if (size > n - pos) return false;
			pos += size;
		}

		if (pos + 12 > n) return false;
		UInt32 xmlSize = Rd32(&win[pos + 4]);
		pos += 12;
		if (xmlSize < 5 || xmlSize > n - pos) return false;

		Item xml;
		xml.name = "config.xml";
		xml.data.resize(xmlSize);
		for (UInt32 i = 0; i < xmlSize; i++)
			xml.data[i] = (Byte)(win[pos + i] ^ kXorKey);
		if (memcmp(xml.data.data(), "<?xml", 5) != 0)
			return false;

		Item p; p.name = "parameters.txt";    Append(p.data, params);
		Item b; b.name = "bundled_files.txt"; Append(b.data, bundled);

		std::vector<Item> files;
		{
			UInt64 streamSize = 0;
			stream->Seek(0, STREAM_SEEK_END, &streamSize);
			UInt64 p2 = base + pos + xmlSize;
			size_t nameIdx = 1;                       
			while (nameIdx < names.size()) {
				Byte h[8];
				size_t r = 8;
				if (stream->Seek((Int64)p2, STREAM_SEEK_SET, nullptr) != S_OK) break;
				if (ReadStream(stream, h, &r) != S_OK || r != 8) break;
				UInt32 sz = Rd32(h), z = Rd32(h + 4);
				if (sz == 0 || z != 0 || p2 + 8 + sz > streamSize) break;
				Item f;
				f.name = names[nameIdx++];
				for (size_t k = 0; k < f.name.size(); k++)
					if (f.name[k] == '\\') f.name[k] = '/';
				f.lazy = true;
				f.off = p2 + 8;
				f.size = sz;
				files.push_back(f);
				p2 += 8 + sz;
			}
		}

		out.clear();
		out.push_back(xml);
		out.push_back(p);
		out.push_back(b);
		for (size_t i = 0; i < files.size(); i++)
			out.push_back(files[i]);
		return true;
	}

} // namespace

class CHandler :
	public IInArchive,
	public CMyUnknownImp
{
public:
	MY_UNKNOWN_IMP1(IInArchive)
		INTERFACE_IInArchive(override)
private:
	std::vector<Item> items;
	CMyComPtr<IInStream> mainStream;
	UInt64 totalSize = 0;

	void CalcTotal() {
		totalSize = 0;
		for (size_t i = 0; i < items.size(); i++)
			totalSize += ItemSize(items[i]);
	}
};

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64*, IArchiveOpenCallback*) MY_NO_THROW_DECL_ONLY
{
	try {
		Close();
		mainStream = inStream;

		UInt64 startPos = 0;
		RINOK(inStream->Seek(0, STREAM_SEEK_CUR, &startPos));
		{
			Byte m[4];
			size_t sz = 4;
			if (ReadStream(inStream, m, &sz) == S_OK && sz == 4 && memcmp(m, kMagic, 4) == 0)
				if (ParseAt(inStream, startPos, items)) {
					CalcTotal();
					return S_OK;
				}
		}
		UInt64 streamSize = 0;
		RINOK(inStream->Seek(0, STREAM_SEEK_END, &streamSize));

		const size_t kChunk = 1 << 20;
		std::vector<Byte> buf(kChunk + 3);
		UInt64 offset = 0;

		while (offset < streamSize) {
			RINOK(inStream->Seek((Int64)offset, STREAM_SEEK_SET, nullptr));
			size_t want = (size_t)((streamSize - offset < kChunk + 3) ? streamSize - offset : kChunk + 3);
			size_t got = want;
			RINOK(ReadStream(inStream, buf.data(), &got));
			if (got < 4) break;

			for (size_t i = 0; i + 4 <= got; i++) {
				if (buf[i] == kMagic[0] && memcmp(&buf[i], kMagic, 4) == 0) {
					if (ParseAt(inStream, offset + i, items)) {
						CalcTotal();
						return S_OK;
					}
				}
			}
			if (got < want) break;
			offset += got - 3;   
		}
		Close();
		return S_FALSE;
	}
	catch (...) {
		Close();
		return E_OUTOFMEMORY;
	}
}

STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
{
	items.clear();
	mainStream.Release();
	totalSize = 0;
	return S_OK;
}

STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
{
	*numItems = (UInt32)items.size();
	return S_OK;
}

static constexpr const PROPID kProps[] = { kpidPath, kpidSize, kpidPackSize };
static constexpr const PROPID kArcProps[] = { kpidTotalPhySize };

IMP_IInArchive_Props
IMP_IInArchive_ArcProps

STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		NWindows::NCOM::CPropVariant prop;
	if (propID == kpidTotalPhySize)
		prop = totalSize;
	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		if (index >= items.size())
			return E_INVALIDARG;

	const Item& it = items[index];
	NWindows::NCOM::CPropVariant prop;

	switch (propID) {
	case kpidPath:
	{
		UString w;
		for (size_t i = 0; i < it.name.size(); i++)
			w += (wchar_t)(unsigned char)it.name[i];
		prop = w;
		break;
	}
	case kpidSize:
	case kpidPackSize:
		prop = (UInt64)ItemSize(it);
		break;
	default:
		break;
	}

	prop.Detach(value);
	return S_OK;
	COM_TRY_END
}

STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode,
	IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
{
	COM_TRY_BEGIN
		const bool all = numItems == (UInt32)(Int32)-1;
	if (all)
		numItems = (UInt32)items.size();

	UInt64 total = 0;
	for (UInt32 i = 0; i < numItems; i++)
		total += ItemSize(items[all ? i : indices[i]]);
	RINOK(extractCallback->SetTotal(total));

	const Int32 askMode = testMode ? NArchive::NExtract::NAskMode::kTest
		: NArchive::NExtract::NAskMode::kExtract;
	UInt64 done = 0;
	std::vector<Byte> buf(1 << 20);

	for (UInt32 i = 0; i < numItems; i++) {
		RINOK(extractCallback->SetCompleted(&done));

		UInt32 index = all ? i : indices[i];
		CMyComPtr<ISequentialOutStream> out;
		RINOK(extractCallback->GetStream(index, &out, askMode));

		const Item& it = items[index];
		done += ItemSize(it);

		if (!testMode && !out)
			continue;
		RINOK(extractCallback->PrepareOperation(askMode));

		Int32 res = NArchive::NExtract::NOperationResult::kOK;
		if (out && ItemSize(it) != 0) {
			if (!it.lazy) {
				if (WriteStream(out, it.data.data(), (UInt32)it.data.size()) != S_OK)
					res = NArchive::NExtract::NOperationResult::kDataError;
			}
			else {
				UInt64 left = it.size, cur = it.off;
				while (left) {
					size_t n = (size_t)(left < buf.size() ? left : buf.size());
					if (mainStream->Seek((Int64)cur, STREAM_SEEK_SET, nullptr) != S_OK ||
						ReadStream(mainStream, buf.data(), &n) != S_OK || n == 0) {
						res = NArchive::NExtract::NOperationResult::kDataError;
						break;
					}
					for (size_t k = 0; k < n; k++)
						buf[k] ^= kXorKey;
					if (WriteStream(out, buf.data(), (UInt32)n) != S_OK) {
						res = NArchive::NExtract::NOperationResult::kDataError;
						break;
					}
					cur += n;
					left -= n;
				}
			}
		}
		out.Release();
		RINOK(extractCallback->SetOperationResult(res));
	}
	return S_OK;
	COM_TRY_END
}

static constexpr const Byte k_Signature[] = { 0xD5, 0x13, 0xE4, 0xE8 };

API_FUNC_IsArc IsArc_Install4j(const Byte* p, size_t size)
{
	if (size < 4)
		return k_IsArc_Res_NEED_MORE;
	if (memcmp(p, k_Signature, 4) != 0)
		return k_IsArc_Res_NO;
	return k_IsArc_Res_YES;
}

REGISTER_ARC_I(
	"Install4j", "exe", 0, 0xAC,
	k_Signature,
	0,
	NArcInfoFlags::kFindSignature,
	IsArc_Install4j,
	0
)