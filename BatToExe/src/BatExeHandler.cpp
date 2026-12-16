#define INITGUID
#include "Alloc.h"
#include "ComTry.h"
#include "ICoder.h"
#include "MyCom.h"
#include "IArchive.h"
#include "PropVariant.h"
#include "RegisterArc.h"
#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#pragma comment(lib, "bcrypt.lib")

namespace {

using Bytes = std::vector<uint8_t>;

const size_t kMaxFileSize = 64 << 20;

struct Resource { std::wstring name; size_t offset; size_t size; };
struct Section  { uint32_t va, rawSize, rawOff, flags; };

uint16_t get16(const Bytes& f, size_t o)
{
    if (o + 2 > f.size()) return 0;
    return static_cast<uint16_t>(f[o] | (f[o + 1] << 8));
}

uint32_t get32(const Bytes& f, size_t o)
{
    return get16(f, o) | (static_cast<uint32_t>(get16(f, o + 2)) << 16);
}

bool isHexName(const std::wstring& s)
{
    if (s.size() < 10) return false;
    for (wchar_t c : s)
        if (!((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F')))
            return false;
    return true;
}

bool rvaToOffset(const std::vector<Section>& secs, uint32_t rva, size_t& off)
{
    for (const Section& s : secs)
        if (rva >= s.va && rva - s.va < s.rawSize) {
            off = static_cast<size_t>(s.rawOff) + (rva - s.va);
            return true;
        }
    return false;
}

bool parsePe(const Bytes& f, std::vector<Section>& secs,
             std::vector<Resource>& out, size_t& rsrcRaw)
{
    if (get16(f, 0) != 0x5A4D) return false;
    const size_t pe = get32(f, 0x3C);
    if (pe >= f.size() || get32(f, pe) != 0x4550) return false;

    const uint16_t numSecs = get16(f, pe + 6);
    const size_t opt = pe + 24;
    const uint16_t magic = get16(f, opt);
    if (magic != 0x10B && magic != 0x20B) return false;
    const uint32_t rsrcRva = get32(f, opt + (magic == 0x10B ? 96 : 112) + 16);

    size_t sh = opt + get16(f, pe + 20);
    for (uint16_t i = 0; i < numSecs && sh + 40 <= f.size(); i++, sh += 40)
        secs.push_back({ get32(f, sh + 12), get32(f, sh + 16),
                         get32(f, sh + 20), get32(f, sh + 36) });

    size_t base = 0;
    if (!rsrcRva || !rvaToOffset(secs, rsrcRva, base)) return false;
    rsrcRaw = base;

    const uint32_t types = get16(f, base + 12) + get16(f, base + 14);
    for (uint32_t t = 0; t < types; t++) {
        const size_t te = base + 16 + t * 8;
        const uint32_t sub = get32(f, te + 4);
        if (get32(f, te) != 10 || !(sub & 0x80000000)) continue;   // RT_RCDATA

        const size_t dir = base + (sub & 0x7FFFFFFF);
        const uint32_t count = get16(f, dir + 12) + get16(f, dir + 14);
        if (count > 64) return false;

        for (uint32_t n = 0; n < count; n++) {
            const size_t ne = dir + 16 + n * 8;
            const uint32_t nameRef = get32(f, ne);
            const uint32_t langRef = get32(f, ne + 4);
            if (!(nameRef & 0x80000000) || !(langRef & 0x80000000)) return false;

            const size_t str = base + (nameRef & 0x7FFFFFFF);
            const uint16_t len = get16(f, str);
            std::wstring name;
            for (uint16_t c = 0; c < len && c < 64; c++)
                name += static_cast<wchar_t>(get16(f, str + 2 + c * 2));
            if (!isHexName(name)) return false;

            const size_t lang = base + (langRef & 0x7FFFFFFF);
            const size_t entry = base + get32(f, lang + 16 + 4);
            const size_t size = get32(f, entry + 4);
            size_t off = 0;
            if (!rvaToOffset(secs, get32(f, entry), off)) return false;
            if (off > f.size() || size > f.size() - off) return false;
            out.push_back({ name, off, size });
        }
    }
    return out.size() >= 3;
}

Bytes rc4(const std::string& key, const Bytes& in)
{
    uint8_t S[256];
    for (int i = 0; i < 256; ++i) S[i] = static_cast<uint8_t>(i);

    uint8_t j = 0;
    for (int i = 0; i < 256; ++i) {
        j = static_cast<uint8_t>(j + S[i] + key[i % key.size()]);
        std::swap(S[i], S[j]);
    }

    Bytes data = in;
    uint8_t i = 0;
    j = 0;
    for (uint8_t& b : data) {
        ++i;
        j = static_cast<uint8_t>(j + S[i]);
        std::swap(S[i], S[j]);
        b ^= S[static_cast<uint8_t>(S[i] + S[j])];
    }
    return data;
}

std::string md5Key(const uint8_t* input)
{
    uint8_t digest[16] = {};
    if (BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0,
                   const_cast<PUCHAR>(input), 8, digest, sizeof(digest)) != 0)
        return std::string();
    static const char hex[] = "0123456789ABCDEF";
    std::string key;
    for (uint8_t b : digest) { key += hex[b >> 4]; key += hex[b & 15]; }
    return key;
}

bool looksLikeBatName(const Bytes& b)
{
    if (b.size() < 5 || b.back() != 0) return false;
    const char* ext = reinterpret_cast<const char*>(b.data() + b.size() - 5);
    return _stricmp(ext, ".bat") == 0 || _stricmp(ext, ".cmd") == 0;
}

bool extractScript(const Bytes& file, std::wstring& outName, Bytes& script)
{
    std::vector<Section> secs;
    std::vector<Resource> res;
    size_t rsrcRaw = 0;
    if (!parsePe(file, secs, res, rsrcRaw)) return false;

    std::vector<Bytes> blobs;
    for (const Resource& r : res)
        blobs.emplace_back(file.begin() + r.offset, file.begin() + r.offset + r.size);

    std::string key;
    for (int pass = 0; pass < 2 && key.empty(); pass++) {
        for (const Section& s : secs) {
            const bool isCode = (s.flags & IMAGE_SCN_MEM_EXECUTE) != 0;
            if (isCode != (pass == 1)) continue;
            if (rsrcRaw >= s.rawOff && rsrcRaw - s.rawOff < s.rawSize) continue;

            size_t end = static_cast<size_t>(s.rawOff) + s.rawSize;
            if (end > file.size()) end = file.size();

            for (size_t off = s.rawOff; off + 8 <= end && key.empty(); off++) {
                const std::string candidate = md5Key(file.data() + off);
                if (candidate.empty()) return false;
                for (const Bytes& b : blobs)
                    if (b.size() <= 260 && looksLikeBatName(rc4(candidate, b))) {
                        key = candidate;
                        break;
                    }
            }
            if (!key.empty()) break;
        }
    }
    if (key.empty()) return false;

    std::string batName;
    script.clear();
    for (const Bytes& b : blobs) {
        const bool zlib = b.size() > 2 && b[0] == 0x78 && b[1] == 0x9C;
        if (b.size() < 2 || zlib) continue;
        const Bytes plain = rc4(key, b);
        if (batName.empty() && b.size() <= 260 && looksLikeBatName(plain))
            batName.assign(plain.begin(), plain.end() - 1);
        else if (plain.size() > script.size())
            script = plain;
    }
    if (script.empty()) return false;
    if (script.back() == 0) script.pop_back();

    const size_t slash = batName.find_last_of("\\/:");
    if (slash != std::string::npos) batName.erase(0, slash + 1);

    wchar_t wide[261] = {};
    if (!MultiByteToWideChar(CP_ACP, 0, batName.c_str(), -1, wide, 261))
        return false;
    outName = wide;
    return true;
}

}  // namespace


class CHandler :
    public IInArchive,
    public CMyUnknownImp
{
public:
    CHandler() {}

    MY_UNKNOWN_IMP1(IInArchive)
    INTERFACE_IInArchive(override)

private:
    std::wstring _name;
    Bytes _script;
    UInt64 _fileSize = 0;
    bool _isOpen = false;
};

STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64* /*maxCheckStartPosition*/, IArchiveOpenCallback* /*callback*/) MY_NO_THROW_DECL_ONLY
{
    try
    {
        Close();

        UInt64 size = 0;
        RINOK(inStream->Seek(0, STREAM_SEEK_END, &size));
        if (size < 1024 || size > kMaxFileSize)
            return S_FALSE;
        RINOK(inStream->Seek(0, STREAM_SEEK_SET, nullptr));

        Bytes file(static_cast<size_t>(size));
        size_t done = 0;
        while (done < file.size())
        {
            UInt32 got = 0;
            RINOK(inStream->Read(file.data() + done, static_cast<UInt32>(file.size() - done), &got));
            if (got == 0)
                return S_FALSE;
            done += got;
        }

        if (!extractScript(file, _name, _script))
            return S_FALSE;

        _fileSize = size;
        _isOpen = true;
        return S_OK;
    }
    catch (...)
    {
        Close();
        return E_OUTOFMEMORY;
    }
}

STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
{
    _name.clear();
    _script.clear();
    _fileSize = 0;
    _isOpen = false;
    return S_OK;
}

STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
{
    *numItems = _isOpen ? 1 : 0;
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
    if (propID == kpidPhySize)
        prop = _fileSize;
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
}

STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
{
    COM_TRY_BEGIN
    if (!_isOpen || index != 0)
        return E_INVALIDARG;

    NWindows::NCOM::CPropVariant prop;
    switch (propID)
    {
    case kpidPath:
        prop = _name.c_str();
        break;
    case kpidSize:
    case kpidPackSize:
        prop = static_cast<UInt64>(_script.size());
        break;
    }
    prop.Detach(value);
    return S_OK;
    COM_TRY_END
}

STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
{
    COM_TRY_BEGIN
    const bool allFilesMode = numItems == (UInt32)(Int32)-1;
    if (!_isOpen || (!allFilesMode && numItems == 0))
        return S_OK;
    if (!allFilesMode && (numItems != 1 || indices[0] != 0))
        return E_INVALIDARG;

    RINOK(extractCallback->SetTotal(_script.size()));

    const Int32 askMode = testMode ? NArchive::NExtract::NAskMode::kTest : NArchive::NExtract::NAskMode::kExtract;

    CMyComPtr<ISequentialOutStream> outStream;
    RINOK(extractCallback->GetStream(0, &outStream, askMode));
    if (!testMode && !outStream)
        return S_OK;

    RINOK(extractCallback->PrepareOperation(askMode));

    Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
    size_t done = 0;
    while (outStream && done < _script.size())
    {
        UInt32 written = 0;
        const HRESULT hr = outStream->Write(_script.data() + done, static_cast<UInt32>(_script.size() - done), &written);
        if (hr != S_OK || written == 0)
        {
            opRes = NArchive::NExtract::NOperationResult::kDataError;
            break;
        }
        done += written;
    }

    outStream.Release();
    return extractCallback->SetOperationResult(opRes);
    COM_TRY_END
}

static constexpr const Byte k_Signature[] = { 'M', 'Z' };

API_FUNC_IsArc IsArc_BatExe(const Byte* p, size_t size)
{
    if (size < 2)
        return k_IsArc_Res_NEED_MORE;
    if (p[0] != 'M' || p[1] != 'Z')
        return k_IsArc_Res_NO;
    return k_IsArc_Res_YES;
}

REGISTER_ARC_I(
    "BatExe", "exe", 0, 0xAC,
    k_Signature,
    0,
    NArcInfoFlags::kPureStartOpen,
    IsArc_BatExe,
    0
)