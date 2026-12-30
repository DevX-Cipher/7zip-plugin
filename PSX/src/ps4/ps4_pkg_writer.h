#pragma once
#include "ps4_pkg_builder.h"

class PS4PKGWriter {
  std::vector<Ps4::InputFile> m_files;
public:
  std::string error;  

  HRESULT addItem(const std::string& path, UInt64 size, IInStream* stream,
    bool isFolder, UInt32 /*flags*/, UInt32 /*type*/) {
    if (isFolder) return S_OK;
    if (size != 0 && !stream) return E_INVALIDARG;
    CMyComPtr<IInStream> in = stream;
    m_files.push_back({ path, size, [in, size](Ps4::Io& out, uint64_t at) {
      if (size == 0) return;
      Ps4::Check(in->Seek(0, STREAM_SEEK_SET, nullptr) == S_OK, "input seek failed");
      Ps4::Bytes buf(1 << 20);
      for (uint64_t done = 0; done < size;) {
        UInt32 want = (UInt32)std::min<uint64_t>(buf.size(), size - done), got = 0;
        Ps4::Check(SUCCEEDED(in->Read(buf.data(), want, &got)) && got != 0, "input read failed");
        out.write(at + done, buf.data(), got);
        done += got;
      }
    } 
  });
    return S_OK;
  }

  HRESULT addItemWithBuffer(const std::string& path, UInt64 size, std::vector<Byte>&& buffer,
    bool isFolder, UInt32, UInt32) {
    if (isFolder) return S_OK;
    if (buffer.size() != size) return E_INVALIDARG;
    Ps4::Bytes data = std::move(buffer);
    m_files.push_back({ path, size, [data](Ps4::Io& out, uint64_t at) { out.write(at, data); } });
    return S_OK;
  }

  HRESULT writeFPKG(ISequentialOutStream* outStream) {
    try {
      const std::string marker = "sce_sys/param.sfo";
      for (const auto& f : m_files) {
        if (f.path.size() <= marker.size() + 1 ||
          f.path.compare(f.path.size() - marker.size() - 1, std::string::npos, "/" + marker) != 0) continue;
        const std::string prefix = f.path.substr(0, f.path.size() - marker.size());
        for (auto& g : m_files) {
          Ps4::Check(g.path.compare(0, prefix.size(), prefix) == 0, "files found outside the game folder");
          g.path.erase(0, prefix.size());
        }
        break;
      }

      wchar_t dir[MAX_PATH + 1], name[MAX_PATH + 1];
      Ps4::Check(GetTempPathW(MAX_PATH, dir) != 0 && GetTempFileNameW(dir, L"ps4", 0, name) != 0, "no temp file");
      FILE* f = nullptr;
      _wfopen_s(&f, name, L"w+bD");  
      Ps4::FileIo work(f);
      Ps4::BuildPkg(m_files, work, Ps4::PkgOptions());

      Check64(_fseeki64(f, 0, SEEK_END) == 0);
      const uint64_t total = (uint64_t)_ftelli64(f);
      Ps4::Bytes buf(1 << 20);
      for (uint64_t at = 0; at < total;) {
        size_t n = (size_t)std::min<uint64_t>(buf.size(), total - at);
        work.read(at, buf.data(), n);
        HRESULT hr = WriteStream(outStream, buf.data(), n);
        if (hr != S_OK) return hr;
        at += n;
      }
      return S_OK;
    }
    catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
    catch (const std::exception& ex) { error = ex.what(); return E_FAIL; }
  }

private:
  static void Check64(bool ok) { Ps4::Check(ok, "seek failed"); }
};