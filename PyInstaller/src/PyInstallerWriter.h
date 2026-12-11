#pragma once

#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "MyCom.h"
#include "IArchive.h"
#include "PropVariant.h"
#include "StreamUtils.h"         
#include "PyInstallerHandler.h"  

namespace PyiWriter {

  enum : int {
    RES_BOOTLOADER_CONSOLE = 9001,   // run.exe
    RES_BOOTLOADER_WINDOWED = 9002,  // runw.exe
    RES_HELPER = 9003,               // pyi7z_build.py
    RES_PYIMOD01 = 9011,             // pyimod01_archive.py
    RES_PYIMOD02 = 9012,             // pyimod02_importers.py
    RES_PYIMOD03 = 9013,             // pyimod03_ctypes.py
    RES_PYIMOD04 = 9014,             // pyimod04_pywin32.py
    RES_PYIBOOT01 = 9015,            // pyiboot01_bootstrap.py
  };

  struct LoaderFile { int id; const wchar_t* name; };
  static const LoaderFile kLoaderFiles[] = {
    { RES_PYIMOD01,  L"pyimod01_archive.py" },
    { RES_PYIMOD02,  L"pyimod02_importers.py" },
    { RES_PYIMOD03,  L"pyimod03_ctypes.py" },
    { RES_PYIMOD04,  L"pyimod04_pywin32.py" },
    { RES_PYIBOOT01, L"pyiboot01_bootstrap.py" },
  };

  struct OutEntry {
    std::string name;            // raw TOC name (UTF-8, no padding)
    char        type = 'x';      // PyInstaller typecode: s m M b x z d n o l a Z
    uint8_t     compressed = 0;  // 0 = stored raw, 1 = zlib
    uint32_t    storedLen = 0;   // bytes occupied in the archive
    uint32_t    origLen = 0;     // uncompressed length
    bool        fromOriginal = false;   // copy raw bytes from the opened exe
    uint64_t    origOffset = 0;         // absolute offset in the opened exe
    std::vector<uint8_t> blob;          // data for new entries
  };

  static void PutBE32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((uint8_t)(x >> 24));
    v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)x);
  }

  static HRESULT CopyRange(IInStream* in, UInt64 pos, UInt64 len, ISequentialOutStream* out) {
    RINOK(in->Seek((Int64)pos, STREAM_SEEK_SET, nullptr));
    std::vector<Byte> buf((size_t)std::min<UInt64>(len, 1u << 20));
    while (len) {
      size_t n = (size_t)std::min<UInt64>(len, buf.size());
      RINOK(ReadStream_FALSE(in, buf.data(), n));
      RINOK(WriteStream(out, buf.data(), n));
      len -= n;
    }
    return S_OK;
  }

  static void AppendToc(std::vector<uint8_t>& toc, uint32_t offset, const OutEntry& e) {
    const uint32_t kFixed = 18;                       // calcsize('!IIIIBc')
    uint32_t nameLen = (uint32_t)e.name.size() + 1;   // + terminating NUL
    uint32_t entryLen = kFixed + nameLen;
    if (entryLen % 16) nameLen += 16 - (entryLen % 16);
    entryLen = kFixed + nameLen;

    PutBE32(toc, entryLen);
    PutBE32(toc, offset);
    PutBE32(toc, e.storedLen);
    PutBE32(toc, e.origLen);
    toc.push_back(e.compressed);
    toc.push_back((uint8_t)e.type);
    toc.insert(toc.end(), e.name.begin(), e.name.end());
    toc.insert(toc.end(), nameLen - e.name.size(), 0);
  }

  static void Classify(const std::string& utf8Path, std::string& rawName, char& type) {
    std::string p = utf8Path;
    std::string low = p;
    for (auto& c : low) c = (char)tolower((unsigned char)c);
    auto ends = [&](const char* s) {
      size_t n = strlen(s);
      return low.size() >= n && low.compare(low.size() - n, n, s) == 0;
      };

    if (ends(".py") || ends(".pyc")) {
      size_t cut = p.find_last_of("\\/");
      if (cut != std::string::npos) p.erase(0, cut + 1);
      p.erase(p.size() - (ends(".pyc") ? 4 : 3));
      rawName = p;
      type = 's';
    }
    else {
      std::replace(p.begin(), p.end(), '/', '\\');
      rawName = p;
      type = (ends(".dll") || ends(".pyd")) ? 'b' : 'x';
    }
  }

  static bool WriteBytesToFile(const std::wstring& path, const void* data, size_t len) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint8_t* p = (const uint8_t*)data;
    bool ok = true;
    while (len && ok) {
      DWORD chunk = (DWORD)std::min<size_t>(len, 1u << 24);
      DWORD put = 0;
      ok = WriteFile(h, p, chunk, &put, nullptr) && put == chunk;
      p += chunk; len -= chunk;
    }
    CloseHandle(h);
    return ok;
  }

  static bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart < (1LL << 30);
    if (ok) {
      out.resize((size_t)sz.QuadPart);
      DWORD got = 0;
      ok = ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr) && got == out.size();
    }
    CloseHandle(h);
    return ok;
  }

  static bool WriteWholeFile(const std::wstring& path, const std::vector<uint8_t>& data) {
    return WriteBytesToFile(path, data.data(), data.size());
  }

  static bool EndsWithNoCase(const std::wstring& s, const wchar_t* suf) {
    size_t n = wcslen(suf);
    return s.size() >= n && _wcsicmp(s.c_str() + s.size() - n, suf) == 0;
  }

  static bool RunCapture(const std::wstring& cmd, const std::wstring& cwd, DWORD& exitCode, std::string& output) {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = nul;

    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
      nullptr, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); return false; }

    char tmp[4096];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof(tmp), &got, nullptr) && got) {
      if (output.size() < (1u << 20)) output.append(tmp, got);
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
  }

  static void DeleteTree(const std::wstring& dir) {   
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
      do {
        std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..") continue;
        std::wstring p = dir + L"\\" + n;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
          DeleteTree(p);
        }
        else {
          SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
          DeleteFileW(p.c_str());
        }
      } while (FindNextFileW(h, &fd));
      FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
  }

  struct WorkDirGuard {
    std::wstring dir;   
    ~WorkDirGuard() { if (!dir.empty()) DeleteTree(dir); }
  };

  static void MakeParentDirs(const std::wstring& filePath) {
    for (size_t i = 0; i < filePath.size(); i++) {
      if (filePath[i] == L'\\' && i > 2)
        CreateDirectoryW(filePath.substr(0, i).c_str(), nullptr);
    }
  }

  static bool LoadRes(int id, const uint8_t*& p, DWORD& n) {
    HMODULE hm = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
      reinterpret_cast<LPCWSTR>(&LoadRes), &hm))
      return false;
    HRSRC r = FindResourceW(hm, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!r) return false;
    HGLOBAL g = LoadResource(hm, r);
    if (!g) return false;
    p = (const uint8_t*)LockResource(g);
    n = SizeofResource(hm, r);
    return p && n;
  }

  static bool ReadAllFromStream(ISequentialInStream* in, std::vector<uint8_t>& data) {
    std::vector<uint8_t> chunk(1u << 20);
    for (;;) {
      UInt32 got = 0;
      if (in->Read(chunk.data(), (UInt32)chunk.size(), &got) != S_OK) return false;
      if (!got) break;
      data.insert(data.end(), chunk.begin(), chunk.begin() + got);
    }
    return true;
  }

  static bool SafeRelPath(const std::wstring& in, std::wstring& out) {
    std::wstring p = in;
    std::replace(p.begin(), p.end(), L'/', L'\\');
    while (!p.empty() && p.front() == L'\\') p.erase(0, 1);
    if (p.size() > 1 && p[1] == L':') return false;
    size_t start = 0;
    while (start <= p.size()) {
      size_t e = p.find(L'\\', start);
      std::wstring part = p.substr(start, e == std::wstring::npos ? std::wstring::npos : e - start);
      if (part == L"..") return false;
      if (e == std::wstring::npos) break;
      start = e + 1;
    }
    out = p;
    return !out.empty();
  }

  static HRESULT CreateFromScripts(ISequentialOutStream* out, UInt32 numItems, IArchiveUpdateCallback* cb) {
    wchar_t tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) return E_FAIL;
    WorkDirGuard guard;
    guard.dir = std::wstring(tmp) + L"pyi7z_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
      std::to_wstring((unsigned long long)GetTickCount64());
    if (!CreateDirectoryW(guard.dir.c_str(), nullptr)) { guard.dir.clear(); return E_FAIL; }
    const std::wstring work = guard.dir + L"\\";
    const std::wstring srcDir = work + L"src";
    const std::wstring loaderDir = work + L"loader";
    CreateDirectoryW(srcDir.c_str(), nullptr);
    CreateDirectoryW(loaderDir.c_str(), nullptr);

    std::vector<std::wstring> rels;        
    for (UInt32 i = 0; i < numItems; i++) {
      Int32 newData = 0, newProps = 0;
      UInt32 idx = (UInt32)-1;
      RINOK(cb->GetUpdateItemInfo(i, &newData, &newProps, &idx));

      NWindows::NCOM::CPropVariant prop;
      RINOK(cb->GetProperty(i, kpidIsDir, &prop));
      bool isDir = (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE);
      prop.Clear();
      if (isDir) continue;

      RINOK(cb->GetProperty(i, kpidPath, &prop));
      if (prop.vt != VT_BSTR) return E_INVALIDARG;
      std::wstring rel;
      bool pathOk = SafeRelPath(std::wstring(prop.bstrVal), rel);
      prop.Clear();
      if (!pathOk) { HandleError(L"Unsafe file path in the list of files to add."); return E_INVALIDARG; }

      CMyComPtr<ISequentialInStream> in;
      RINOK(cb->GetStream(i, &in));
      if (!in) continue;
      std::vector<uint8_t> data;
      if (!ReadAllFromStream(in, data)) return E_FAIL;
      in.Release();

      std::wstring dest = srcDir + L"\\" + rel;
      MakeParentDirs(dest);
      if (!WriteWholeFile(dest, data)) { HandleError(L"Could not write a temporary file."); return E_FAIL; }
      rels.push_back(rel);
      RINOK(cb->SetOperationResult(NArchive::NUpdate::NOperationResult::kOK));
    }

    int mainIdx = -1;
    for (size_t i = 0; i < rels.size(); i++) {
      if (!(EndsWithNoCase(rels[i], L".py") || EndsWithNoCase(rels[i], L".pyw"))) continue;
      std::wstring base = rels[i].substr(rels[i].find_last_of(L'\\') == std::wstring::npos ? 0 : rels[i].find_last_of(L'\\') + 1);
      if (_wcsicmp(base.c_str(), L"main.py") == 0 || _wcsicmp(base.c_str(), L"main.pyw") == 0) { mainIdx = (int)i; break; }
      if (mainIdx < 0) mainIdx = (int)i;
    }
    if (mainIdx < 0) {
      HandleError(L"Add at least one .py file (your main script) to create an exe.");
      return E_INVALIDARG;
    }
    const std::wstring mainRel = rels[mainIdx];
    const bool windowed = EndsWithNoCase(mainRel, L".pyw");

    {
      const uint8_t* p; DWORD n;
      if (!LoadRes(RES_HELPER, p, n) || !WriteBytesToFile(work + L"pyi7z_build.py", p, n)) {
        HandleError(L"The plugin is missing its embedded build helper (resource " L"9003" L").\n"
          L"Run make_resources.py and rebuild the plugin.");
        return E_FAIL;
      }
      for (const auto& lf : kLoaderFiles) {
        if (!LoadRes(lf.id, p, n) || !WriteBytesToFile(loaderDir + L"\\" + lf.name, p, n)) {
          HandleError((std::wstring(L"The plugin is missing an embedded PyInstaller file: ") + lf.name +
            L"\nRun make_resources.py and rebuild the plugin.").c_str());
          return E_FAIL;
        }
      }
    }

    const std::wstring pkgPath = work + L"app.pkg";
    {
      std::wstring a;
      a += L"--main=" + srcDir + L"\\" + mainRel + L"\n";
      a += L"--loader=" + loaderDir + L"\n";
      a += L"--out=" + pkgPath + L"\n";
      a += L"--path=" + srcDir + L"\n";
      for (size_t i = 0; i < rels.size(); i++) {
        if ((int)i == mainIdx) continue;
        if (EndsWithNoCase(rels[i], L".py")) continue;   
        a += L"--data=" + rels[i] + L"|" + srcDir + L"\\" + rels[i] + L"\n";
      }
      std::string u8 = wideToUtf8(a);
      if (!WriteBytesToFile(work + L"args.txt", u8.data(), u8.size())) return E_FAIL;
    }

    const std::wstring tail = L" \"" + work + L"pyi7z_build.py\" \"@" + work + L"args.txt\"";
    const wchar_t* launchers[] = { L"py -3", L"python" };
    bool built = false;
    std::string lastOut;
    for (const wchar_t* l : launchers) {
      DWORD code = 1;
      std::string o;
      if (!RunCapture(std::wstring(l) + tail, work, code, o)) { lastOut = "(could not start '" + std::string(l == launchers[0] ? "py" : "python") + "')"; continue; }
      lastOut = o;
      if (code == 0) { built = true; break; }
      if (o.find("[pyi7z]") != std::string::npos) break;    
    }
    if (!built) {
      std::wstring msg = L"Building the exe failed.\n\nPython 3 must be installed on this PC "
        L"(the 'py' launcher or 'python' on PATH).\n\n";
      if (lastOut.size() > 2000) lastOut = lastOut.substr(lastOut.size() - 2000);
      int n = MultiByteToWideChar(CP_UTF8, 0, lastOut.c_str(), (int)lastOut.size(), nullptr, 0);
      std::wstring w(n > 0 ? n : 0, L'\0');
      if (n > 0) MultiByteToWideChar(CP_UTF8, 0, lastOut.c_str(), (int)lastOut.size(), &w[0], n);
      HandleError(msg + w);
      return E_FAIL;
    }

    const uint8_t* boot = nullptr; DWORD bootLen = 0;
    if (!LoadRes(windowed ? RES_BOOTLOADER_WINDOWED : RES_BOOTLOADER_CONSOLE, boot, bootLen)) {
      HandleError(L"The plugin is missing its embedded PyInstaller bootloader.\nRun make_resources.py and rebuild the plugin.");
      return E_FAIL;
    }
    RINOK(WriteStream(out, boot, bootLen));

    HANDLE h = CreateFileW(pkgPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { HandleError(L"The build helper did not produce an archive."); return E_FAIL; }
    std::vector<uint8_t> buf(1u << 20);
    HRESULT res = S_OK;
    for (;;) {
      DWORD got = 0;
      if (!ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr)) { res = E_FAIL; break; }
      if (!got) break;
      res = WriteStream(out, buf.data(), got);
      if (res != S_OK) break;
    }
    CloseHandle(h);
    return res;
  }

  static bool CompileWithPython(const std::vector<uint8_t>& src, const std::wstring& coName,
    uint32_t pyver, std::vector<uint8_t>& codeBlob) {
    wchar_t tmpDir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmpDir)) return false;
    std::wstring base = std::wstring(tmpDir) + L"pyi7z_" +
      std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(GetTickCount());
    std::wstring inPath = base + L".py", outPath = base + L".bin";
    if (!WriteWholeFile(inPath, src)) return false;

    std::wstring cmd = L"py -" + std::to_wstring(pyver / 100) + L"." + std::to_wstring(pyver % 100) +
      L" -c \"import sys,marshal;c=compile(open(sys.argv[1],'rb').read(),sys.argv[2],'exec',dont_inherit=True);"
      L"open(sys.argv[3],'wb').write(marshal.dumps(c))\" \"" +
      inPath + L"\" \"" + coName + L"\" \"" + outPath + L"\"";
    DWORD code = 1;
    std::string o;
    bool ok = RunCapture(cmd, L"", code, o) && code == 0 && ReadWholeFile(outPath, codeBlob);
    DeleteFileW(inPath.c_str());
    DeleteFileW(outPath.c_str());
    return ok && !codeBlob.empty();
  }

  static OutEntry FromArchiveItem(const PyInstallerHandler& h, const PyInstallerHandler::ArchiveEntry& it) {
    OutEntry e;
    e.name = it.rawName;
    e.type = it.compressionType.empty() ? 'x' : it.compressionType[0];
    e.compressed = it.compressionFlag;
    e.storedLen = it.compressedSize;
    e.origLen = it.uncompressedSize;
    e.fromOriginal = true;
    e.origOffset = h.overlayPos + it.entryPos;
    return e;
  }

  static HRESULT UpdateExisting(PyInstallerHandler& h, IInStream* orig, ISequentialOutStream* out,
    UInt32 numItems, IArchiveUpdateCallback* cb) {
    if (!h.cookieIs21) { HandleError(L"Only PyInstaller 2.1+ executables (88-byte cookie) can be updated."); return E_NOTIMPL; }

    std::vector<OutEntry> entries, fresh;

    for (UInt32 i = 0; i < numItems; i++) {
      Int32 newData = 0, newProps = 0;
      UInt32 idx = (UInt32)-1;
      RINOK(cb->GetUpdateItemInfo(i, &newData, &newProps, &idx));

      if (!newData && idx != (UInt32)-1) {
        if (idx >= h.items.size()) return E_INVALIDARG;
        entries.push_back(FromArchiveItem(h, h.items[idx]));
        continue;
      }

      NWindows::NCOM::CPropVariant prop;
      RINOK(cb->GetProperty(i, kpidIsDir, &prop));
      if (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE) continue;
      prop.Clear();

      RINOK(cb->GetProperty(i, kpidPath, &prop));
      if (prop.vt != VT_BSTR) return E_INVALIDARG;
      std::wstring wpath(prop.bstrVal);
      prop.Clear();

      CMyComPtr<ISequentialInStream> in;
      RINOK(cb->GetStream(i, &in));
      if (!in) continue;

      std::vector<uint8_t> data;
      if (!ReadAllFromStream(in, data)) return E_FAIL;
      in.Release();

      OutEntry e;
      Classify(wideToUtf8(wpath), e.name, e.type);

      if (e.type == 's') {
        std::vector<uint8_t> code;
        if (EndsWithNoCase(wpath, L".pyc")) {
          if (data.size() <= 16) return E_INVALIDARG;
          code.assign(data.begin() + 16, data.end());
        }
        else {
          std::wstring coName = std::wstring(e.name.begin(), e.name.end()) + L".py";
          if (!CompileWithPython(data, coName, h.pyver, code)) {
            HandleError(L"Could not compile the .py file.\n\n"
              L"The 'py' launcher must be installed with the same Python version the "
              L"exe was built with, and the script must have no syntax errors.");
            return E_FAIL;
          }
        }
        data.swap(code);
      }

      e.compressed = 0;
      e.storedLen = e.origLen = (uint32_t)data.size();
      e.blob.swap(data);
      fresh.push_back(std::move(e));

      RINOK(cb->SetOperationResult(NArchive::NUpdate::NOperationResult::kOK));
    }

    for (auto& f : fresh) {
      bool replaced = false;
      for (auto& e : entries) {
        if (e.type == f.type && e.name == f.name) {
          e = std::move(f);
          replaced = true;
          break;
        }
      }
      if (!replaced) entries.push_back(std::move(f));
    }

    RINOK(CopyRange(orig, 0, h.overlayPos, out));

    std::vector<uint8_t> toc;
    UInt64 pos = 0;
    for (auto& e : entries) {
      if (pos + e.storedLen > 0xFFFFFFF0ull) return E_FAIL;   
      AppendToc(toc, (uint32_t)pos, e);
      if (e.fromOriginal) {
        RINOK(CopyRange(orig, e.origOffset, e.storedLen, out));
      }
      else {
        RINOK(WriteStream(out, e.blob.data(), e.blob.size()));
      }
      pos += e.storedLen;
    }

    RINOK(WriteStream(out, toc.data(), toc.size()));

    static const uint8_t kMagic[8] = { 'M', 'E', 'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E };
    std::vector<uint8_t> cookie(kMagic, kMagic + 8);
    PutBE32(cookie, (uint32_t)(pos + toc.size() + 88));   // archive length incl. cookie
    PutBE32(cookie, (uint32_t)pos);                       // toc offset
    PutBE32(cookie, (uint32_t)toc.size());                // toc length
    PutBE32(cookie, h.pyver);                             // e.g. 311
    cookie.insert(cookie.end(), h.pylibName, h.pylibName + 64);
    return WriteStream(out, cookie.data(), cookie.size());
  }

  static HRESULT Update(PyInstallerHandler& hOpened, IInStream* origOpened, ISequentialOutStream* out,
    UInt32 numItems, IArchiveUpdateCallback* cb) {
    const bool creating = (!origOpened || hOpened.items.empty());
    if (creating)
      return CreateFromScripts(out, numItems, cb);
    return UpdateExisting(hOpened, origOpened, out, numItems, cb);
  }

}  // namespace PyiWriter