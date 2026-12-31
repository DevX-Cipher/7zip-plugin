#define INITGUID
#include <vector>

#include "ComTry.h"
#include "MyCom.h"
#include "IArchive.h"
#include "ProgressUtils.h"
#include "RegisterArc.h"
#include "StreamUtils.h"
#include "PropVariant.h"
#include "log.h"
#include "PakReader.h"
#include <bcrypt.h>
#include <wincrypt.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace NUEPak {

	using NREPak::Get32;
	using NREPak::Get64;

	const UInt32 kMagic = 0x5A6F12E1;
	const UInt64 kMaxSize = (UInt64)1 << 31;

	enum EKind { kNone, kZlib, kOodle, kZstd, kOther };

	struct CCursor
	{
		const Byte* p;
		size_t left;
		bool ok;
		CCursor(const Byte* data, size_t size) : p(data), left(size), ok(true) {}
		const Byte* Take(size_t n)
		{
			if (!ok || n > left) { ok = false; return NULL; }
			const Byte* r = p;
			p += n;
			left -= n;
			return r;
		}
		Byte U8() { const Byte* b = Take(1); return b ? *b : 0; }
		UInt32 U32() { const Byte* b = Take(4); return b ? Get32(b) : 0; }
		UInt64 U64() { const Byte* b = Take(8); return b ? Get64(b) : 0; }

		std::string Str()
		{
			const Int32 len = (Int32)U32();
			if (len >= 0)
			{
				const Byte* b = Take((size_t)len);
				return (b && len) ? std::string((const char*)b, (size_t)len - 1) : std::string();
			}
			const size_t units = (size_t)(0 - (Int64)len);
			const Byte* b = Take(units * 2);
			if (!b || units < 2)
				return std::string();
			std::wstring w((const wchar_t*)b, units - 1);
			const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
			if (n <= 0)
				return std::string();
			std::string s(n, 0);
			WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, NULL, NULL);
			return s;
		}
	};

	struct CBlock { UInt64 Start, End; };  

	struct CItem
	{
		UInt64 Offset = 0, PackSize = 0, Size = 0;
		UInt32 Method = 0, BlockSize = 0;
		bool Encrypted = false;
		std::vector<CBlock> Blocks;
		UString Path;
	};

	typedef SIZE_T(WINAPI* OodleFunc)(const void*, SIZE_T, void*, SIZE_T,
		int, int, int, void*, SIZE_T, void*, void*, void*, SIZE_T, int);

	static OodleFunc LoadOodle()
	{
		HMODULE self = NULL;
		if (!GetModuleHandleExW(
			GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			(LPCWSTR)&kMagic, &self))
			return NULL;
		wchar_t path[MAX_PATH];
		const DWORD len = GetModuleFileNameW(self, path, MAX_PATH);
		if (len == 0 || len >= MAX_PATH)
			return NULL;
		std::wstring dir(path, len);
		dir.resize(dir.find_last_of(L'\\') + 1);

		WIN32_FIND_DATAW fd;
		const HANDLE find = FindFirstFileW((dir + L"oo2core_*.dll").c_str(), &fd);
		if (find == INVALID_HANDLE_VALUE)
			return NULL;
		FindClose(find);
		const HMODULE dll = LoadLibraryW((dir + fd.cFileName).c_str());
		return dll ? (OodleFunc)(void*)GetProcAddress(dll, "OodleLZ_Decompress") : NULL;
	}

	static bool ZlibBlock(const Byte* src, size_t srcSize, Byte* dst, size_t dstSize)
	{
		ByteVector* bv = bytevector_create(dstSize < 256 ? 256 : dstSize);
		if (!bv)
			return false;
		size_t consumed = 0;
		const bool ok = zlib_decompress_no_checksum(src, srcSize, bv, &consumed) == 0
			&& bv->length == dstSize;
		if (ok && dstSize)
			memcpy(dst, bv->data, dstSize);
		bytevector_free(bv);
		return ok;
	}

	static int HexVal(wchar_t c)
	{
		if (c >= L'0' && c <= L'9') return c - L'0';
		if (c >= L'a' && c <= L'f') return c - L'a' + 10;
		if (c >= L'A' && c <= L'F') return c - L'A' + 10;
		return -1;
	}

	static bool ParseKey(const wchar_t* s, Byte key[32])
	{
		std::wstring t(s);
		t.erase(0, t.find_first_not_of(L" \t\r\n"));
		t.erase(t.find_last_not_of(L" \t\r\n") + 1);

		if (t.compare(0, 2, L"0x") == 0 || t.compare(0, 2, L"0X") == 0)
		{
			t.erase(0, 2);
			if (t.size() != 64)
				return false;
			for (int i = 0; i < 32; i++)
			{
				const int hi = HexVal(t[i * 2]), lo = HexVal(t[i * 2 + 1]);
				if (hi < 0 || lo < 0)
					return false;
				key[i] = (Byte)((hi << 4) | lo);
			}
			return true;
		}

		if (t.size() == 32 || t.size() == 64)
		{
			for (int i = 0; i < 32; i++)
			{
				if (t[i] > 0xFF)
					return false;
				key[i] = (Byte)t[i];
			}
			return true;
		}

		DWORD n = 32;
		return CryptStringToBinaryW(t.c_str(), 0, CRYPT_STRING_BASE64, key, &n, NULL, NULL) && n == 32;
	}

	static bool AesDecrypt(const Byte* key, Byte* data, size_t size)
	{
		if (size % 16 || size > 0xFFFFFFFF)
			return false;
		BCRYPT_ALG_HANDLE alg = NULL;
		BCRYPT_KEY_HANDLE h = NULL;
		ULONG done = 0;
		const bool ok =
			BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0))
			&& BCRYPT_SUCCESS(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
				(PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0))
			&& BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(alg, &h, NULL, 0, (PUCHAR)key, 32, 0))
			&& BCRYPT_SUCCESS(BCryptDecrypt(h, data, (ULONG)size, NULL, NULL, 0,
				data, (ULONG)size, &done, 0));
		if (h) BCryptDestroyKey(h);
		if (alg) BCryptCloseAlgorithmProvider(alg, 0);
		return ok && done == size;
	}

	static bool Sha1Matches(const Byte* data, size_t size, const Byte* expected)
	{
		BCRYPT_ALG_HANDLE alg = NULL;
		BCRYPT_HASH_HANDLE h = NULL;
		Byte digest[20];
		const bool ok =
			BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, 0))
			&& BCRYPT_SUCCESS(BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0))
			&& BCRYPT_SUCCESS(BCryptHashData(h, (PUCHAR)data, (ULONG)size, 0))
			&& BCRYPT_SUCCESS(BCryptFinishHash(h, digest, sizeof(digest), 0));
		if (h) BCryptDestroyHash(h);
		if (alg) BCryptCloseAlgorithmProvider(alg, 0);
		return ok && memcmp(digest, expected, 20) == 0;
	}

	class CReader
	{
	public:
		CObjectVector<CItem> Items;
		UInt64 FileSize = 0;
		bool IndexEncrypted = false;
		UString Password;

		void Clear()
		{
			Items.Clear();
			_stream.Release();
			FileSize = 0;
			IndexEncrypted = false;
			Password.Empty();
			_hasKey = false;
			if (!_oodle)
				_oodleTried = false;
		}

		HRESULT AskKey(IUnknown* callback)
		{
			if (_hasKey)
				return S_OK;
			RINOK(AskPassword(callback));
			_hasKey = ParseKey(Password.Ptr(), _key);
			if (!_hasKey)
				logDebug(L"UEPak: key must be 64 hex digits or base64 of 32 bytes");
			return _hasKey ? S_OK : S_FALSE;
		}

		HRESULT AskPassword(IUnknown* callback)
		{
			if (!callback)
				return S_FALSE;
			CMyComPtr<ICryptoGetTextPassword> getPassword;
			callback->QueryInterface(IID_ICryptoGetTextPassword, (void**)&getPassword);
			if (!getPassword)
				return S_FALSE;
			BSTR s = NULL;
			const HRESULT hr = getPassword->CryptoGetTextPassword(&s);
			if (hr == S_OK && s)
				Password = s;
			SysFreeString(s);
			return hr;
		}

		HRESULT Open(IInStream* stream, IArchiveOpenCallback* callback)
		{
			Clear();
			_stream = stream;
			RINOK(stream->Seek(0, STREAM_SEEK_END, &FileSize));

			static const struct { unsigned size, magicPos; } kFooters[] = {
				{ 221, 17 },{ 222, 17 },{ 189, 17 },{ 61, 17 },{ 45, 1 },{ 44, 0 } };
			Byte f[222];
			const Byte* m = NULL;
			unsigned footerSize = 0;
			for (const auto& ft : kFooters)
			{
				if (FileSize < ft.size)
					continue;
				RINOK(ReadAt(FileSize - ft.size, f, ft.size));
				const UInt32 ver = Get32(f + ft.magicPos + 4);
				if (Get32(f + ft.magicPos) == kMagic && ver >= 1 && ver <= 11)
				{
					m = f + ft.magicPos;
					footerSize = ft.size;
					_version = ver;
					break;
				}
			}
			if (!m)
				return S_FALSE;
			_byteMethod = (_version == 8 && footerSize == 189);

			const UInt64 indexOffset = Get64(m + 8);
			const UInt64 indexSize = Get64(m + 16);
			IndexEncrypted = (footerSize != 44 && m[-1] != 0);
			if (IndexEncrypted)
				RINOK(AskKey(callback));
			if (indexSize > (1 << 28) || indexOffset > FileSize || indexSize > FileSize - indexOffset)
				return S_FALSE;

			_numNames = 0;
			if (_version >= 8)
			{
				const Byte* names = m + 44; 
				if (_version == 9)
					names += 1;              
				_numNames = _byteMethod ? 4 : 5;
				for (unsigned i = 0; i < _numNames; i++)
				{
					memcpy(_names[i], names + i * 32, 32);
					_names[i][32] = 0;
				}
			}

			CByteBuffer index((size_t)indexSize);
			RINOK(ReadAt(indexOffset, index, (size_t)indexSize));
			if (IndexEncrypted && (!AesDecrypt(_key, index, (size_t)indexSize)
				|| !Sha1Matches(index, (size_t)indexSize, m + 24)))
			{
				logDebug(L"UEPak: key does not match this pak (index hash mismatch)");
				return S_FALSE;
			}
			CCursor c(index, (size_t)indexSize);
			const std::string mount = c.Str();
			const UInt32 count = c.U32();
			if (!c.ok || count > 2000000)
				return S_FALSE;
			logDebug(L"UEPak: version=%u entries=%u", _version, (unsigned)count);

			const HRESULT res = (_version >= 10) ? ReadNewIndex(c, mount) : ReadOldIndex(c, mount, count);
			if (res == S_OK)
				logDebug(L"UEPak: listed %u files", (unsigned)Items.Size());
			else
				logDebug(L"UEPak: index parse failed");
			return res;
		}

		bool HasOodle()
		{
			if (!_oodleTried)
			{
				_oodleTried = true;
				_oodle = LoadOodle();
			}
			return _oodle != NULL;
		}

		bool OodleMissing()
		{
			for (unsigned i = 0; i < Items.Size(); i++)
				if (Kind(Items[i].Method) == kOodle)
					return !HasOodle();
			return false;
		}

		HRESULT Decode(const CItem& item, CByteBuffer& out)
		{
			if (item.Size > kMaxSize || item.PackSize > kMaxSize || (item.Encrypted && !_hasKey))
				return E_NOTIMPL;
			const size_t size = (size_t)item.Size;
			out.Alloc(size);
			const EKind kind = Kind(item.Method);
			if (kind == kNone)
			{
				CByteBuffer buf;
				RINOK(ReadData(item.Offset + HeaderSize(0, 0), size, item.Encrypted, buf));
				out.CopyFrom(buf, size);
				return S_OK;
			}
			if (kind == kOther)
				return E_NOTIMPL;
			if (kind == kOodle && !HasOodle())
			{
				logDebug(L"UEPak: Oodle DLL not available, cannot decode");
				return E_NOTIMPL;
			}

			size_t pos = 0;
			for (size_t i = 0; i < item.Blocks.size(); i++)
			{
				const CBlock& b = item.Blocks[i];
				if (b.End <= b.Start || b.End > FileSize || b.End - b.Start > kMaxSize)
					return S_FALSE;
				size_t raw = size - pos;
				if (item.Blocks.size() > 1 && item.BlockSize < raw)
					raw = item.BlockSize;
				const size_t n = (size_t)(b.End - b.Start);
				CByteBuffer src;
				RINOK(ReadData(b.Start, n, item.Encrypted, src));
				Byte* dst = (Byte*)out + pos;

				bool ok;
				if (kind == kZlib)
					ok = ZlibBlock(src, n, dst, raw);
				else if (kind == kZstd)
				{
					size_t written = 0;
					ok = NREPak::ZstdUnpack(src, n, dst, raw, written) && written == raw;
				}
				else
					ok = _oodle((const Byte*)src, n, dst, raw, 1, 0, 0,
						NULL, 0, NULL, NULL, NULL, 0, 3) == raw;
				if (!ok)
				{
					logDebug(L"UEPak: block %u failed in %s", (unsigned)i, (const wchar_t*)item.Path);
					return S_FALSE;
				}
				pos += raw;
			}
			return pos == size ? S_OK : S_FALSE;
		}

		const wchar_t* MethodName(UInt32 method) 
		{
			switch (Kind(method))
			{
			case kNone: return L"Store";
			case kZlib: return L"Zlib";
			case kOodle: return HasOodle() ? L"Oodle" : L"Oodle (DLL missing)";
			case kZstd: return L"Zstd";
			default: return L"Unknown";
			}
		}

	private:
		CMyComPtr<IInStream> _stream;
		UInt32 _version = 0;
		bool _byteMethod = false;
		char _names[5][33] = {};
		unsigned _numNames = 0;
		OodleFunc _oodle = NULL;
		bool _oodleTried = false;
		Byte _key[32] = {};
		bool _hasKey = false;

		HRESULT ReadData(UInt64 off, size_t n, bool enc, CByteBuffer& buf)
		{
			const size_t stored = enc ? (n + 15) & ~(size_t)15 : n;
			if (off > FileSize || stored > FileSize - off)
				return S_FALSE;
			buf.Alloc(stored);
			if (stored)
				RINOK(ReadAt(off, buf, stored));
			if (enc && !AesDecrypt(_key, buf, stored))
				return S_FALSE;
			return S_OK;
		}

		HRESULT ReadAt(UInt64 off, void* data, size_t size)
		{
			RINOK(_stream->Seek((Int64)off, STREAM_SEEK_SET, NULL));
			return ReadStream_FALSE(_stream, data, size);
		}

		EKind Kind(UInt32 method) const
		{
			if (method == 0)
				return kNone;
			if (_version < 8)
				return (method & 1) ? kZlib : kOther;
			if (method > _numNames)
				return kOther;
			const char* n = _names[method - 1];
			if (_stricmp(n, "Zlib") == 0) return kZlib;
			if (_stricmp(n, "Oodle") == 0) return kOodle;
			if (_stricmp(n, "Zstd") == 0) return kZstd;
			return kOther;
		}

		UInt64 HeaderSize(UInt32 method, size_t blocks) const
		{
			UInt64 n = 8 + 8 + 8 + (_byteMethod ? 1 : 4) + 20;
			if (_version == 1)
				n += 8;
			if (_version >= 3)
				n += 5 + (method ? 4 + 16 * (UInt64)blocks : 0);
			return n;
		}

		bool ReadRecord(CCursor& c, CItem& it)
		{
			it.Offset = c.U64();
			it.PackSize = c.U64();
			it.Size = c.U64();
			it.Method = _byteMethod ? c.U8() : c.U32();
			if (_version == 1)
				c.U64();  
			c.Take(20);   
			if (_version >= 3)
			{
				if (it.Method)
				{
					const UInt32 n = c.U32();
					if (!c.ok || n > c.left / 16)
						return false;
					const UInt64 base = (_version >= 5) ? it.Offset : 0;
					it.Blocks.resize(n);
					for (CBlock& b : it.Blocks)
					{
						b.Start = base + c.U64();
						b.End = base + c.U64();
					}
				}
				it.Encrypted = (c.U8() & 1) != 0;
				it.BlockSize = c.U32();
			}
			return c.ok;
		}

		bool ReadEncoded(CCursor& c, CItem& it)
		{
			const UInt32 flags = c.U32();
			it.BlockSize = (flags & 0x3F) == 0x3F ? c.U32() : (flags & 0x3F) << 11;
			const UInt32 numBlocks = (flags >> 6) & 0xFFFF;
			it.Encrypted = (flags & (1u << 22)) != 0;
			it.Method = (flags >> 23) & 0x3F;
			it.Offset = (flags & (1u << 31)) ? c.U32() : c.U64();
			it.Size = (flags & (1u << 30)) ? c.U32() : c.U64();
			it.PackSize = it.Size;
			if (it.Method)
				it.PackSize = (flags & (1u << 29)) ? c.U32() : c.U64();
			if (!c.ok)
				return false;

			UInt64 start = it.Offset + HeaderSize(it.Method, numBlocks);
			it.Blocks.resize(numBlocks);
			if (numBlocks == 1 && !it.Encrypted)
			{
				it.Blocks[0].Start = start;
				it.Blocks[0].End = start + it.PackSize;
				return true;
			}
			for (CBlock& b : it.Blocks)
			{
				const UInt32 n = c.U32();
				b.Start = start;
				b.End = start + n;
				start += it.Encrypted ? (((UInt64)n + 15) & ~(UInt64)15) : n;
			}
			return c.ok;
		}

		void Add(CItem& it, std::string path)
		{
			for (;;)
			{
				if (path.compare(0, 3, "../") == 0) path.erase(0, 3);
				else if (!path.empty() && path[0] == '/') path.erase(0, 1);
				else break;
			}
			it.Path = NREPak::ToPath(path);
			Items.Add(it);
		}

		HRESULT ReadOldIndex(CCursor& c, const std::string& mount, UInt32 count)
		{
			for (UInt32 i = 0; i < count; i++)
			{
				const std::string name = c.Str();
				CItem it;
				if (!ReadRecord(c, it))
					return S_FALSE;
				Add(it, mount + name);
			}
			return S_OK;
		}

		HRESULT ReadNewIndex(CCursor& c, const std::string& mount)
		{
			c.U64();  
			if (c.U32())
				c.Take(8 + 8 + 20);  
			UInt64 dirOffset = 0, dirSize = 0;
			const Byte* dirHash = NULL;
			const bool hasDirs = c.U32() != 0;
			if (hasDirs)
			{
				dirOffset = c.U64();
				dirSize = c.U64();
				dirHash = c.Take(20);
			}
			const UInt32 encodedSize = c.U32();
			const Byte* encoded = c.Take(encodedSize);
			const UInt32 numPlain = c.U32();
			if (!c.ok || numPlain > c.left)
				return S_FALSE;
			std::vector<CItem> plain(numPlain);  
			for (CItem& it : plain)
				if (!ReadRecord(c, it))
					return S_FALSE;

			if (!hasDirs)  
			{
				CCursor e(encoded, encodedSize);
				unsigned i = 0;
				while (e.left)
				{
					CItem it;
					if (!ReadEncoded(e, it))
						return S_FALSE;
					Add(it, "file_" + std::to_string(i++));
				}
				for (CItem& it : plain)
					Add(it, "file_" + std::to_string(i++));
				return S_OK;
			}

			if (dirSize > (1 << 28) || dirOffset > FileSize || dirSize > FileSize - dirOffset)
				return S_FALSE;
			CByteBuffer dirs((size_t)dirSize);
			RINOK(ReadAt(dirOffset, dirs, (size_t)dirSize));
			if (IndexEncrypted && (!AesDecrypt(_key, dirs, (size_t)dirSize)
				|| !Sha1Matches(dirs, (size_t)dirSize, dirHash)))
				return S_FALSE;
			CCursor d(dirs, (size_t)dirSize);
			const UInt32 numDirs = d.U32();
			for (UInt32 i = 0; i < numDirs && d.ok; i++)
			{
				std::string dir = d.Str();
				if (dir == "/")
					dir.clear();
				const UInt32 numFiles = d.U32();
				for (UInt32 k = 0; k < numFiles && d.ok; k++)
				{
					const std::string name = d.Str();
					const Int32 loc = (Int32)d.U32();
					if (!d.ok || loc == (Int32)0x80000000)  
						continue;
					if (loc >= 0)
					{
						if ((UInt32)loc >= encodedSize)
							return S_FALSE;
						CCursor e(encoded + loc, encodedSize - loc);
						CItem it;
						if (!ReadEncoded(e, it))
							return S_FALSE;
						Add(it, mount + dir + name);
					}
					else
					{
						const size_t n = (size_t)(-(loc + 1));
						if (n >= plain.size())
							return S_FALSE;
						CItem it = plain[n];
						Add(it, mount + dir + name);
					}
				}
			}
			return d.ok ? S_OK : S_FALSE;
		}
	};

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
		CReader _reader;
	};

	static constexpr const PROPID kProps[] =
	{
		kpidPath,
		kpidSize,
		kpidPackSize,
		kpidMethod,
		kpidEncrypted
	};

	static constexpr const PROPID kArcProps[] =
	{
		kpidPhySize,
		kpidWarning
	};

	IMP_IInArchive_Props
		IMP_IInArchive_ArcProps

		STDMETHODIMP CHandler::Open(IInStream* inStream, const UInt64*, IArchiveOpenCallback* callback) MY_NO_THROW_DECL_ONLY
	{
		COM_TRY_BEGIN
			Close();
		const HRESULT res = _reader.Open(inStream, callback);
		if (res != S_OK)
			_reader.Clear();
		return res;
		COM_TRY_END
	}

	STDMETHODIMP CHandler::Close() MY_NO_THROW_DECL_ONLY
	{
		_reader.Clear();
		return S_OK;
	}

	STDMETHODIMP CHandler::GetNumberOfItems(UInt32* numItems) MY_NO_THROW_DECL_ONLY
	{
		*numItems = _reader.Items.Size();
		return S_OK;
	}

	STDMETHODIMP CHandler::GetArchiveProperty(PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
	{
		COM_TRY_BEGIN
			NWindows::NCOM::CPropVariant prop;
		if (propID == kpidPhySize)
			prop = _reader.FileSize;
		else if (propID == kpidWarning && _reader.OodleMissing())
			prop = L"Oodle files can't be extracted: put oo2core_*.dll (matching 32/64-bit) in the plugin folder, then reopen.";
		prop.Detach(value);
		return S_OK;
		COM_TRY_END
	}

	STDMETHODIMP CHandler::GetProperty(UInt32 index, PROPID propID, PROPVARIANT* value) MY_NO_THROW_DECL_ONLY
	{
		COM_TRY_BEGIN
			if (index >= (UInt32)_reader.Items.Size())
				return E_INVALIDARG;
		const CItem& item = _reader.Items[index];
		NWindows::NCOM::CPropVariant prop;
		switch (propID)
		{
		case kpidPath: prop = item.Path; break;
		case kpidSize: prop = (UInt64)item.Size; break;
		case kpidPackSize: prop = (UInt64)item.PackSize; break;
		case kpidMethod: prop = _reader.MethodName(item.Method); break;
		case kpidEncrypted: prop = item.Encrypted; break;
		}
		prop.Detach(value);
		return S_OK;
		COM_TRY_END
	}

	STDMETHODIMP CHandler::Extract(const UInt32* indices, UInt32 numItems, Int32 testMode, IArchiveExtractCallback* extractCallback) MY_NO_THROW_DECL_ONLY
	{
		COM_TRY_BEGIN
			const bool all = (numItems == (UInt32)(Int32)-1);
		if (all)
			numItems = _reader.Items.Size();
		if (numItems == 0)
			return S_OK;

		UInt64 total = 0;
		for (UInt32 i = 0; i < numItems; i++)
			total += _reader.Items[all ? i : indices[i]].Size;
		RINOK(extractCallback->SetTotal(total));

		for (UInt32 i = 0; i < numItems; i++)
			if (_reader.Items[all ? i : indices[i]].Encrypted)
			{
				const HRESULT hr = _reader.AskKey(extractCallback);
				if (hr != S_OK && hr != S_FALSE)
					return hr;
				break;
			}

		CLocalProgress* lps = new CLocalProgress;
		CMyComPtr<ICompressProgressInfo> progress = lps;
		lps->Init(extractCallback, false);

		const Int32 askMode = testMode ?
			NArchive::NExtract::NAskMode::kTest :
			NArchive::NExtract::NAskMode::kExtract;
		UInt64 done = 0;

		for (UInt32 i = 0; i < numItems; i++)
		{
			lps->InSize = lps->OutSize = done;
			RINOK(lps->SetCur());

			const UInt32 index = all ? i : indices[i];
			const CItem& item = _reader.Items[index];
			CMyComPtr<ISequentialOutStream> outStream;
			RINOK(extractCallback->GetStream(index, &outStream, askMode));
			done += item.Size;
			if (!testMode && !outStream)
				continue;
			RINOK(extractCallback->PrepareOperation(askMode));

			CByteBuffer data;
			const HRESULT res = _reader.Decode(item, data);
			Int32 opRes = NArchive::NExtract::NOperationResult::kOK;
			if (res == S_FALSE)
				opRes = NArchive::NExtract::NOperationResult::kDataError;
			else if (res == E_NOTIMPL)
				opRes = NArchive::NExtract::NOperationResult::kUnsupportedMethod;
			else
			{
				RINOK(res);
				if (outStream && data.Size() != 0)
				{
					RINOK(WriteStream(outStream, data, data.Size()));
				}
			}
			outStream.Release();
			RINOK(extractCallback->SetOperationResult(opRes));
		}
		return S_OK;
		COM_TRY_END
	}

	STDMETHODIMP CHandler::GetStream(UInt32 index, ISequentialInStream** stream)
	{
		COM_TRY_BEGIN
			* stream = NULL;
		if (index >= (UInt32)_reader.Items.Size())
			return E_INVALIDARG;
		NREPak::CMemInStream* spec = new NREPak::CMemInStream;
		CMyComPtr<ISequentialInStream> result = spec;
		const HRESULT res = _reader.Decode(_reader.Items[index], spec->Buf);
		if (res != S_OK)
			return res;
		*stream = result.Detach();
		return S_OK;
		COM_TRY_END
	}

	static const Byte k_Signature[] = { 0, 0, 0, 0, 0, 0, 0, 0 };

	API_FUNC_IsArc IsArc_UEPak(const Byte* p, size_t size)
	{
		if (size < 8)
			return k_IsArc_Res_NEED_MORE;
		return memcmp(p, k_Signature, 8) == 0 ? k_IsArc_Res_YES : k_IsArc_Res_NO;
	}

	REGISTER_ARC_I(
		"UEPak", "pak", 0, 0xAD,
		k_Signature,
		0,
		0,
		IsArc_UEPak,
		0
	)

}