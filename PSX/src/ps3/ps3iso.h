#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "IArchive.h"
#include "MyCom.h"
#include "PropVariant.h"
#include "StreamUtils.h"
#include "common/log.h"

class PS3ISOWriter
{
public:
  bool excludePS3Update = true;
  bool requireParamSfo = true;

  HRESULT Write(ISequentialOutStream* outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
  {
    if (!outStream || !callback)
      return E_INVALIDARG;

    Reset();
    logDebug(L"PS3ISO: Write called, numItems=" + std::to_wstring(numItems));

    std::vector<RawItem> raw;
    RINOK(CollectItems(numItems, callback, raw));
    RINOK(BuildTree(raw));
    Finalize();
    RINOK(LoadTitleId(callback));
    RINOK(Layout());
    RINOK(EmitImage(outStream, callback));

    logDebug(L"PS3ISO: image written, sectors=" + std::to_wstring(toc_));
    return S_OK;
  }

private:
  typedef std::uint8_t  u8;
  typedef std::uint16_t u16;
  typedef std::uint32_t u32;
  typedef std::uint64_t u64;

  enum { kSector = 2048, kChunk = 1 << 20 };

  struct Stamp {
    u8 b[7];
    Stamp() { std::memset(b, 0, sizeof(b)); }
  };

  struct Source { UInt32 index; u64 size; };

  struct RawItem {
    UInt32 index = 0;
    std::vector<std::u16string> parts;
    bool isDir = false;
    u64  size = 0;
    Stamp date;
    bool hasDate = false;
  };

  struct FileNode {
    std::u16string wname;
    std::string    iname;
    std::vector<Source> src;
    u64  size = 0;
    u32  lba = 0;
    Stamp date;
    bool dead = false;
  };

  struct DirNode {
    std::u16string wname;
    std::string    iname;
    int  parent = -1;
    std::vector<int> subdirs;
    std::vector<int> files;
    u32  lba[2] = { 0, 0 };
    u32  secs[2] = { 0, 0 };
    Stamp date;
    u32  pathNo = 0;
  };

  std::vector<DirNode>  dirs_;
  std::vector<FileNode> files_;
  std::vector<int>      dirOrder_;
  std::vector<int>      fileOrder_;
  std::map<std::pair<int, std::string>, int> dirLookup_;
  std::map<UInt32, std::vector<u8> > sfoCache_;

  std::string titleId_;
  bool   haveSfo_ = false;
  UInt32 sfoIndex_ = 0;
  u64    sfoSize_ = 0;

  u32 pathLba_[4] = { 0, 0, 0, 0 };
  u32 pathSize_[2] = { 0, 0 };
  u32 filesStart_ = 0;
  u32 toc_ = 0;
  Stamp now_;
  char  nowStr_[64];

  void Reset()
  {
    dirs_.clear(); files_.clear(); dirOrder_.clear(); fileOrder_.clear();
    dirLookup_.clear(); sfoCache_.clear();
    titleId_.clear(); haveSfo_ = false; sfoIndex_ = 0; sfoSize_ = 0;
    pathLba_[0] = pathLba_[1] = pathLba_[2] = pathLba_[3] = 0;
    pathSize_[0] = pathSize_[1] = 0; filesStart_ = 0; toc_ = 0;

    SYSTEMTIME st;
    GetSystemTime(&st);
    now_ = MakeStamp(st);
    std::snprintf(nowStr_, sizeof(nowStr_), "%04u%02u%02u%02u%02u%02u00",
      (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
      (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
  }

  static Stamp MakeStamp(const SYSTEMTIME& st)
  {
    Stamp s;
    s.b[0] = (u8)((st.wYear - 1900) & 255);
    s.b[1] = (u8)(st.wMonth & 15);
    s.b[2] = (u8)(st.wDay & 31);
    s.b[3] = (u8)st.wHour;
    s.b[4] = (u8)st.wMinute;
    s.b[5] = (u8)st.wSecond;
    s.b[6] = 0;
    return s;
  }

  static void Put721(u8* p, u32 n) { p[0] = n & 255; p[1] = (n >> 8) & 255; }
  static void Put722(u8* p, u32 n) { p[0] = (n >> 8) & 255; p[1] = n & 255; }
  static void Put723(u8* p, u32 n) { Put721(p, n); Put722(p + 2, n); }
  static void Put731(u8* p, u32 n) { p[0] = n & 255; p[1] = (n >> 8) & 255; p[2] = (n >> 16) & 255; p[3] = (n >> 24) & 255; }
  static void Put732(u8* p, u32 n) { p[0] = (n >> 24) & 255; p[1] = (n >> 16) & 255; p[2] = (n >> 8) & 255; p[3] = n & 255; }
  static void Put733(u8* p, u32 n) { Put731(p, n); Put732(p + 4, n); }

  static u32 Secs(u64 bytes) { return (u32)((bytes + kSector - 1) / kSector); }

  static std::u16string ToU16(const std::wstring& w)
  {
    std::u16string r;
    r.reserve(w.size());
    for (size_t i = 0; i < w.size(); i++) {
      u32 cp = (u32)w[i];
      if (cp >= 0x10000) {
        cp -= 0x10000;
        r.push_back((char16_t)(0xD800 + (cp >> 10)));
        r.push_back((char16_t)(0xDC00 + (cp & 0x3FF)));
      }
      else {
        r.push_back((char16_t)cp);
      }
    }
    return r;
  }

  static std::string ToUtf8(const std::u16string& s)
  {
    std::string r;
    for (size_t i = 0; i < s.size(); i++) {
      u32 cp = s[i];
      if (cp >= 0xD800 && cp < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (u32)(s[i + 1] - 0xDC00);
        i++;
      }
      if (cp < 0x80) r.push_back((char)cp);
      else if (cp < 0x800) { r.push_back((char)(0xC0 | (cp >> 6))); r.push_back((char)(0x80 | (cp & 63))); }
      else if (cp < 0x10000) { r.push_back((char)(0xE0 | (cp >> 12))); r.push_back((char)(0x80 | ((cp >> 6) & 63))); r.push_back((char)(0x80 | (cp & 63))); }
      else { r.push_back((char)(0xF0 | (cp >> 18))); r.push_back((char)(0x80 | ((cp >> 12) & 63))); r.push_back((char)(0x80 | ((cp >> 6) & 63))); r.push_back((char)(0x80 | (cp & 63))); }
    }
    return r;
  }

  static std::string IsoName(const std::u16string& w)
  {
    std::string s = ToUtf8(w);
    for (size_t i = 0; i < s.size(); i++)
      if (s[i] >= 'a' && s[i] <= 'z') s[i] = (char)(s[i] - 32);
    return s;
  }

  static char16_t UpU(char16_t c) { return (c >= 'a' && c <= 'z') ? (char16_t)(c - 32) : c; }

  static bool IEq(const std::u16string& a, const char* b)
  {
    size_t n = std::strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++)
      if (UpU(a[i]) != UpU((char16_t)(unsigned char)b[i])) return false;
    return true;
  }

  static bool IEq(const std::u16string& a, const std::u16string& b)
  {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
      if (UpU(a[i]) != UpU(b[i])) return false;
    return true;
  }

  static bool SplitPath(const wchar_t* path, std::vector<std::u16string>& parts)
  {
    std::wstring cur;
    for (const wchar_t* p = path; ; ++p) {
      if (*p == 0 || *p == L'/' || *p == L'\\') {
        if (cur == L"..") return false;
        if (!cur.empty() && cur != L".") parts.push_back(ToU16(cur));
        cur.clear();
        if (*p == 0) break;
      }
      else {
        cur.push_back(*p);
      }
    }
    return true;
  }

  HRESULT CollectItems(UInt32 numItems, IArchiveUpdateCallback* cb, std::vector<RawItem>& raw)
  {
    raw.reserve(numItems);
    for (UInt32 i = 0; i < numItems; i++) {
      Int32 newData = 0, newProps = 0;
      UInt32 indexInArchive = (UInt32)-1;
      RINOK(cb->GetUpdateItemInfo(i, &newData, &newProps, &indexInArchive));

      if (indexInArchive != (UInt32)-1 && newData == 0) {
        logDebug(L"PS3ISO: updating an existing ISO is not supported");
        return E_NOTIMPL;
      }

      RawItem it;
      it.index = i;

      NWindows::NCOM::CPropVariant prop;
      RINOK(cb->GetProperty(i, kpidPath, &prop));
      if (prop.vt != VT_BSTR) return E_INVALIDARG;
      if (!SplitPath(prop.bstrVal, it.parts)) {
        logDebug(L"PS3ISO: path contains '..'");
        return E_INVALIDARG;
      }
      prop.Clear();

      RINOK(cb->GetProperty(i, kpidIsDir, &prop));
      it.isDir = (prop.vt == VT_BOOL && prop.boolVal != VARIANT_FALSE);
      prop.Clear();

      if (!it.isDir) {
        RINOK(cb->GetProperty(i, kpidSize, &prop));
        if (prop.vt == VT_UI8) it.size = prop.uhVal.QuadPart;
        else if (prop.vt == VT_UI4) it.size = prop.ulVal;
        else return E_INVALIDARG;
        prop.Clear();
      }

      RINOK(cb->GetProperty(i, kpidMTime, &prop));
      if (prop.vt == VT_FILETIME) {
        SYSTEMTIME st;
        if (FileTimeToSystemTime(&prop.filetime, &st)) {
          it.date = MakeStamp(st);
          it.hasDate = true;
        }
      }
      prop.Clear();

      raw.push_back(std::move(it));
    }
    return S_OK;
  }

  HRESULT EnsureDir(const std::u16string* names, size_t n, int& out)
  {
    int cur = 0;
    for (size_t i = 0; i < n; i++) {
      std::string iname = IsoName(names[i]);
      if (iname.empty()) return E_INVALIDARG;
      std::pair<int, std::string> key(cur, iname);
      std::map<std::pair<int, std::string>, int>::iterator it = dirLookup_.find(key);
      if (it != dirLookup_.end()) { cur = it->second; continue; }

      DirNode d;
      d.wname = names[i];
      d.iname = iname;
      d.parent = cur;
      d.date = now_;
      dirs_.push_back(d);
      int idx = (int)dirs_.size() - 1;
      dirs_[cur].subdirs.push_back(idx);
      dirLookup_[key] = idx;
      cur = idx;
    }
    out = cur;
    return S_OK;
  }

  HRESULT BuildTree(const std::vector<RawItem>& raw)
  {
    size_t strip = 0;
    bool rootHasGame = false;
    for (size_t i = 0; i < raw.size(); i++)
      if (!raw[i].parts.empty() && IEq(raw[i].parts[0], "PS3_GAME")) rootHasGame = true;

    if (!rootHasGame) {
      bool common = true, containsGame = false;
      const std::u16string* top = nullptr;
      for (size_t i = 0; i < raw.size() && common; i++) {
        const RawItem& r = raw[i];
        if (r.parts.empty()) continue;
        if (!top) top = &r.parts[0];
        else if (!IEq(r.parts[0], *top)) { common = false; break; }
        if (r.parts.size() >= 2 && IEq(r.parts[1], "PS3_GAME")) containsGame = true;
      }
      if (common && top && containsGame) {
        strip = 1;
        logDebug(L"PS3ISO: stripping wrapper folder");
      }
    }

    DirNode root;
    root.date = now_;
    dirs_.push_back(root);

    for (size_t i = 0; i < raw.size(); i++) {
      const RawItem& r = raw[i];
      if (r.parts.size() <= strip) continue;
      const std::u16string* names = &r.parts[strip];
      size_t n = r.parts.size() - strip;

      int d = 0;
      if (r.isDir) {
        RINOK(EnsureDir(names, n, d));
        if (r.hasDate) dirs_[d].date = r.date;
        continue;
      }

      RINOK(EnsureDir(names, n - 1, d));
      if (excludePS3Update && IEq(dirs_[d].wname, "PS3_UPDATE"))
        continue;

      FileNode f;
      f.wname = names[n - 1];
      Source s; s.index = r.index; s.size = r.size;
      f.src.push_back(s);
      f.size = r.size;
      f.date = r.hasDate ? r.date : now_;
      files_.push_back(f);
      dirs_[d].files.push_back((int)files_.size() - 1);

      if (dirs_[d].parent == 0 && IEq(dirs_[d].wname, "PS3_GAME") && IEq(f.wname, "PARAM.SFO")) {
        haveSfo_ = true;
        sfoIndex_ = r.index;
        sfoSize_ = r.size;
      }
    }
    return S_OK;
  }

  static bool EndsWith66600(const std::u16string& s)
  {
    static const char16_t suf[] = u".66600";
    return s.size() > 6 && s.compare(s.size() - 6, 6, suf) == 0;
  }

  static bool IsSplitTail(const std::u16string& s)
  {
    static const char16_t suf[] = u".666";
    return s.size() > 6 && s.compare(s.size() - 6, 4, suf) == 0;
  }

  void Finalize()
  {
    for (size_t di = 0; di < dirs_.size(); di++) {
      DirNode& d = dirs_[di];

      std::map<std::u16string, int> byName;
      for (size_t k = 0; k < d.files.size(); k++)
        byName[files_[d.files[k]].wname] = d.files[k];

      for (size_t k = 0; k < d.files.size(); k++) {
        FileNode& f = files_[d.files[k]];
        if (f.dead || !EndsWith66600(f.wname)) continue;
        std::u16string base = f.wname.substr(0, f.wname.size() - 6);
        for (int n = 1; n < 100; n++) {
          std::u16string nm = base;
          nm += u".666";
          nm.push_back((char16_t)(u'0' + n / 10));
          nm.push_back((char16_t)(u'0' + n % 10));
          std::map<std::u16string, int>::iterator it = byName.find(nm);
          if (it == byName.end()) break;
          FileNode& p = files_[it->second];
          f.src.insert(f.src.end(), p.src.begin(), p.src.end());
          f.size += p.size;
          p.dead = true;
        }
        f.wname = base;
      }

      std::vector<int> live;
      for (size_t k = 0; k < d.files.size(); k++) {
        FileNode& f = files_[d.files[k]];
        if (f.dead || IsSplitTail(f.wname)) continue;
        f.iname = IsoName(f.wname);
        live.push_back(d.files[k]);
      }
      d.files.swap(live);

      std::sort(d.files.begin(), d.files.end(), [this](int a, int b) {
        if (files_[a].iname != files_[b].iname) return files_[a].iname < files_[b].iname;
        return files_[a].wname < files_[b].wname;
        });
      std::sort(d.subdirs.begin(), d.subdirs.end(), [this](int a, int b) {
        return dirs_[a].iname < dirs_[b].iname;
        });
    }
  }

  static bool ParseTitleId(const std::vector<u8>& d, std::string& out)
  {
    if (d.size() < 0x14 || std::memcmp(d.data(), "\0PSF", 4) != 0) return false;
    auto rd16 = [&](size_t o) -> u32 { return (o + 2 <= d.size()) ? (u32)(d[o] | (d[o + 1] << 8)) : 0; };
    auto rd32 = [&](size_t o) -> u32 { return (o + 4 <= d.size()) ? (u32)(d[o] | (d[o + 1] << 8) | (d[o + 2] << 16) | ((u32)d[o + 3] << 24)) : 0; };
    u32 keyStart = rd32(8), dataStart = rd32(12), count = rd32(16);

    for (u32 i = 0; i < count; i++) {
      size_t e = 0x14 + (size_t)i * 16;
      if (e + 16 > d.size()) break;
      size_t k = (size_t)keyStart + rd16(e);
      if (k >= d.size()) continue;
      size_t kend = k;
      while (kend < d.size() && d[kend]) kend++;
      if (std::string((const char*)&d[k], kend - k) != "TITLE_ID") continue;

      size_t v = (size_t)dataStart + rd32(e + 12);
      size_t maxLen = rd32(e + 4);
      if (v >= d.size()) return false;
      std::string val;
      for (size_t j = v; j < d.size() && j < v + maxLen && d[j]; j++) val.push_back((char)d[j]);
      if (val.size() > 4 && val[4] != '-') val.insert(4, "-");
      out = val;
      return !out.empty();
    }
    return false;
  }

  HRESULT LoadTitleId(IArchiveUpdateCallback* cb)
  {
    if (haveSfo_ && sfoSize_ > 0 && sfoSize_ <= (4u << 20)) {
      std::vector<u8> buf((size_t)sfoSize_);
      CMyComPtr<ISequentialInStream> in;
      RINOK(cb->GetStream(sfoIndex_, &in));
      if (!in) return E_FAIL;
      RINOK(ReadStream_FALSE(in, buf.data(), buf.size()));
      in.Release();
      RINOK(cb->SetOperationResult(NArchive::NExtract::NOperationResult::kOK));

      if (ParseTitleId(buf, titleId_))
        logDebug(L"PS3ISO: title id = " + std::wstring(titleId_.begin(), titleId_.end()));
      sfoCache_[sfoIndex_].swap(buf);
    }

    if (titleId_.empty()) {
      if (requireParamSfo) {
        logDebug(L"PS3ISO: PS3_GAME/PARAM.SFO (with TITLE_ID) not found");
        return E_INVALIDARG;
      }
      titleId_ = "PS3";
    }
    return S_OK;
  }

  void CollectFiles(int d)
  {
    for (size_t i = 0; i < dirs_[d].files.size(); i++) fileOrder_.push_back(dirs_[d].files[i]);
    for (size_t i = 0; i < dirs_[d].subdirs.size(); i++) CollectFiles(dirs_[d].subdirs[i]);
  }

  static void NameBytes(const std::string& iso, const std::u16string& wide, int side, bool fileSuffix, std::vector<u8>& out)
  {
    out.clear();
    if (side == 0) {
      out.assign(iso.begin(), iso.end());
      if (fileSuffix) { out.push_back(';'); out.push_back('1'); }
    }
    else {
      for (size_t i = 0; i < wide.size(); i++) { out.push_back((u8)(wide[i] >> 8)); out.push_back((u8)(wide[i] & 255)); }
      if (fileSuffix) { out.push_back(0); out.push_back(';'); out.push_back(0); out.push_back('1'); }
    }
  }

  HRESULT BuildDirExtent(int d, int side, std::vector<u8>& out) const
  {
    out.clear();
    const DirNode& dn = dirs_[d];
    const DirNode& par = dirs_[dn.parent < 0 ? 0 : dn.parent];

    auto add = [&](const u8* name, size_t nameLen, u32 extent, u32 size, const Stamp& st, u8 flags) -> HRESULT {
      size_t len = 33 + nameLen + 6;
      len += len & 1;
      if (len > 255) {
        logDebug(L"PS3ISO: file or folder name too long");
        return E_INVALIDARG;
      }
      size_t inSector = out.size() & (kSector - 1);
      if (inSector + len > kSector) out.resize(out.size() + (kSector - inSector), 0);
      size_t pos = out.size();
      out.resize(pos + len, 0);
      u8* p = &out[pos];
      p[0] = (u8)len;
      Put733(p + 2, extent);
      Put733(p + 10, size);
      std::memcpy(p + 18, st.b, 7);
      p[25] = flags;
      Put723(p + 28, 1);
      p[32] = (u8)nameLen;
      if (nameLen) std::memcpy(p + 33, name, nameLen);
      return S_OK;
      };

    const u8 dot = 0, dotdot = 1;
    RINOK(add(&dot, 1, dn.lba[side], dn.secs[side] * kSector, dn.date, 2));
    RINOK(add(&dotdot, 1, par.lba[side], par.secs[side] * kSector, par.date, 2));

    std::vector<u8> nm;
    for (size_t i = 0; i < dn.files.size(); i++) {
      const FileNode& f = files_[dn.files[i]];
      NameBytes(f.iname, f.wname, side, true, nm);
      u64 parts = f.size ? (f.size + 0xFFFFF7FFULL) / 0xFFFFF800ULL : 1;
      u64 left = f.size;
      u64 lba = f.lba;
      for (u64 k = 0; k < parts; k++) {
        bool more = (k + 1 != parts);
        u32 fsize = more ? 0xFFFFF800u : (u32)left;
        RINOK(add(nm.data(), nm.size(), (u32)lba, fsize, f.date, more ? 0x80 : 0));
        left -= fsize;
        lba += Secs(fsize);
      }
    }
    for (size_t i = 0; i < dn.subdirs.size(); i++) {
      const DirNode& c = dirs_[dn.subdirs[i]];
      NameBytes(c.iname, c.wname, side, false, nm);
      RINOK(add(nm.data(), nm.size(), c.lba[side], c.secs[side] * kSector, c.date, 2));
    }

    out.resize(((out.size() + kSector - 1) / kSector) * kSector, 0);
    return S_OK;
  }

  HRESULT BuildPathTable(int side, bool bigEndian, std::vector<u8>& out) const
  {
    out.clear();
    std::vector<u8> nm;
    for (size_t k = 0; k < dirOrder_.size(); k++) {
      int d = dirOrder_[k];
      const DirNode& dn = dirs_[d];
      if (d == 0) { nm.assign(1, 0); }
      else { NameBytes(dn.iname, dn.wname, side, false, nm); }
      if (nm.size() > 255) return E_INVALIDARG;

      size_t pos = out.size();
      out.resize(pos + 8 + nm.size(), 0);
      u8* p = &out[pos];
      p[0] = (u8)nm.size();
      u32 parent = (d == 0) ? 1 : dirs_[dn.parent].pathNo;
      if (bigEndian) { Put732(p + 2, dn.lba[side]); Put722(p + 6, parent); }
      else { Put731(p + 2, dn.lba[side]); Put721(p + 6, parent); }
      std::memcpy(p + 8, nm.data(), nm.size());
      if (out.size() & 1) out.push_back(0);
    }
    return S_OK;
  }

  HRESULT Layout()
  {
    dirOrder_.clear();
    dirOrder_.push_back(0);
    for (size_t k = 0; k < dirOrder_.size(); k++) {
      const std::vector<int>& sub = dirs_[dirOrder_[k]].subdirs;
      for (size_t j = 0; j < sub.size(); j++) dirOrder_.push_back(sub[j]);
    }
    if (dirOrder_.size() > 65535) return E_FAIL;
    for (size_t k = 0; k < dirOrder_.size(); k++) dirs_[dirOrder_[k]].pathNo = (u32)k + 1;

    std::vector<u8> tmp;
    RINOK(BuildPathTable(0, false, tmp)); pathSize_[0] = (u32)tmp.size();
    RINOK(BuildPathTable(1, false, tmp)); pathSize_[1] = (u32)tmp.size();

    pathLba_[0] = 20;
    pathLba_[1] = pathLba_[0] + Secs(pathSize_[0]);
    pathLba_[2] = pathLba_[1] + Secs(pathSize_[0]);
    pathLba_[3] = pathLba_[2] + Secs(pathSize_[1]);
    u32 dllba = pathLba_[3] + Secs(pathSize_[1]);
    if (dllba < 32) dllba = 32;

    u32 dlsz = 0, dwsz = 0;
    for (size_t k = 0; k < dirOrder_.size(); k++) {
      DirNode& d = dirs_[dirOrder_[k]];
      RINOK(BuildDirExtent(dirOrder_[k], 0, tmp)); d.secs[0] = (u32)(tmp.size() / kSector); dlsz += d.secs[0];
      RINOK(BuildDirExtent(dirOrder_[k], 1, tmp)); d.secs[1] = (u32)(tmp.size() / kSector); dwsz += d.secs[1];
    }

    u32 lba0 = dllba, lba1 = dllba + dlsz;
    for (size_t k = 0; k < dirOrder_.size(); k++) {
      DirNode& d = dirs_[dirOrder_[k]];
      d.lba[0] = lba0; lba0 += d.secs[0];
      d.lba[1] = lba1; lba1 += d.secs[1];
    }
    filesStart_ = dllba + dlsz + dwsz;

    fileOrder_.clear();
    CollectFiles(0);
    u64 lba = filesStart_;
    for (size_t k = 0; k < fileOrder_.size(); k++) {
      files_[fileOrder_[k]].lba = (u32)lba;
      lba += Secs(files_[fileOrder_[k]].size);
    }
    if (lba > 0xFFFFFFFFULL) return E_FAIL;
    toc_ = (u32)lba;
    return S_OK;
  }

  void WriteRootRecord(u8* p, int side) const
  {
    const DirNode& r = dirs_[0];
    p[0] = 34;
    Put733(p + 2, r.lba[side]);
    Put733(p + 10, r.secs[side] * kSector);
    std::memcpy(p + 18, r.date.b, 7);
    p[25] = 2;
    Put723(p + 28, 1);
    p[32] = 1;
    p[33] = 0;
  }

  HRESULT BuildSystemArea(std::vector<u8>& sys) const
  {
    u8* s = sys.data();

    s[3] = 1;
    Put732(s + 0x8, 0);
    Put732(s + 0xC, toc_ - 1);
    std::memcpy(s + 0x800, "PlayStation3", 13);
    std::memset(s + 0x810, 32, 0x20);
    std::memcpy(s + 0x810, titleId_.data(), (std::min)((size_t)10, titleId_.size()));
    {
      std::random_device rd;
      for (size_t i = 0; i < 0x1B0; i++) s[0x840 + i] = (u8)rd();
      for (size_t i = 0; i < 0x10; i++)  s[0x9F0 + i] = (u8)rd();
    }

    static const char* kVol = "PS3VOLUME";

    u8* v = s + 0x8000;
    v[0] = 1; std::memcpy(v + 1, "CD001", 5); v[6] = 1;
    std::memset(v + 8, 32, 32);
    std::memset(v + 40, 32, 32); std::memcpy(v + 40, kVol, 9);
    Put733(v + 80, toc_);
    Put723(v + 120, 1); Put723(v + 124, 1); Put723(v + 128, kSector);
    Put733(v + 132, pathSize_[0]);
    Put731(v + 140, pathLba_[0]); Put731(v + 144, 0);
    Put732(v + 148, pathLba_[1]); Put732(v + 152, 0);
    WriteRootRecord(v + 156, 0);
    std::memset(v + 190, 32, 128); std::memcpy(v + 190, kVol, 9);
    std::memset(v + 318, 32, 128);
    std::memset(v + 446, 32, 128);
    std::memset(v + 574, 32, 128);
    std::memset(v + 702, 32, 37);
    std::memset(v + 739, 32, 37);
    std::memset(v + 776, 32, 37);
    std::memcpy(v + 813, nowStr_, 16);
    std::memcpy(v + 830, "0000000000000000", 16);
    std::memcpy(v + 847, "0000000000000000", 16);
    std::memcpy(v + 864, "0000000000000000", 16);
    v[881] = 1;

    v = s + 0x8800;
    v[0] = 2; std::memcpy(v + 1, "CD001", 5); v[6] = 1;
    for (int i = 0; i < 9; i++) { v[40 + 2 * i] = 0; v[41 + 2 * i] = (u8)kVol[i]; }
    Put733(v + 80, toc_);
    Put723(v + 120, 1);
    v[88] = 0x25; v[89] = 0x2F; v[90] = 0x40;
    Put723(v + 124, 1); Put723(v + 128, kSector);
    Put733(v + 132, pathSize_[1]);
    Put731(v + 140, pathLba_[2]); Put731(v + 144, 0);
    Put732(v + 148, pathLba_[3]); Put732(v + 152, 0);
    WriteRootRecord(v + 156, 1);
    for (int i = 0; i < 9; i++) { v[190 + 2 * i] = 0; v[191 + 2 * i] = (u8)kVol[i]; }
    std::memcpy(v + 813, nowStr_, 16);
    std::memcpy(v + 830, "0000000000000000", 16);
    std::memcpy(v + 847, "0000000000000000", 16);
    std::memcpy(v + 864, "0000000000000000", 16);
    v[881] = 1;

    v = s + 0x9000;
    v[0] = 255; std::memcpy(v + 1, "CD001", 5);

    std::vector<u8> t;
    for (int i = 0; i < 4; i++) {
      RINOK(BuildPathTable(i >> 1, (i & 1) != 0, t));
      std::memcpy(s + (size_t)pathLba_[i] * kSector, t.data(), t.size());
    }

    for (size_t k = 0; k < dirOrder_.size(); k++) {
      int d = dirOrder_[k];
      for (int side = 0; side < 2; side++) {
        RINOK(BuildDirExtent(d, side, t));
        if (t.size() != (size_t)dirs_[d].secs[side] * kSector) return E_FAIL;
        std::memcpy(s + (size_t)dirs_[d].lba[side] * kSector, t.data(), t.size());
      }
    }
    return S_OK;
  }

  HRESULT EmitImage(ISequentialOutStream* out, IArchiveUpdateCallback* cb)
  {
    u64 total = (u64)filesStart_ * kSector;
    for (size_t k = 0; k < fileOrder_.size(); k++)
      total += (u64)Secs(files_[fileOrder_[k]].size) * kSector;
    RINOK(cb->SetTotal(total));

    {
      std::vector<u8> sys((size_t)filesStart_ * kSector, 0);
      RINOK(BuildSystemArea(sys));
      RINOK(WriteStream(out, sys.data(), sys.size()));
    }
    u64 done = (u64)filesStart_ * kSector;
    RINOK(cb->SetCompleted(&done));

    std::vector<u8> buf(kChunk);
    u64 curLba = filesStart_;

    for (size_t k = 0; k < fileOrder_.size(); k++) {
      const FileNode& f = files_[fileOrder_[k]];
      if (f.lba != curLba) return E_FAIL;

      for (size_t si = 0; si < f.src.size(); si++) {
        const Source& src = f.src[si];
        if (src.size == 0) continue;

        std::map<UInt32, std::vector<u8> >::iterator c = sfoCache_.find(src.index);
        if (c != sfoCache_.end() && c->second.size() == src.size) {
          RINOK(WriteStream(out, c->second.data(), c->second.size()));
          done += src.size;
          RINOK(cb->SetCompleted(&done));
          continue;
        }

        CMyComPtr<ISequentialInStream> in;
        RINOK(cb->GetStream(src.index, &in));
        if (!in) return E_FAIL;

        u64 left = src.size;
        while (left) {
          size_t want = (size_t)(std::min)((u64)buf.size(), left);
          size_t got = want;
          RINOK(ReadStream(in, buf.data(), &got));
          if (got != want) {
            logDebug(L"PS3ISO: input file shorter than reported size");
            return E_FAIL;
          }
          RINOK(WriteStream(out, buf.data(), got));
          left -= got;
          done += got;
          RINOK(cb->SetCompleted(&done));
        }
        in.Release();
        RINOK(cb->SetOperationResult(NArchive::NExtract::NOperationResult::kOK));
      }

      u64 pad = (u64)Secs(f.size) * kSector - f.size;
      if (pad) {
        std::vector<u8> zero((size_t)pad, 0);
        RINOK(WriteStream(out, zero.data(), zero.size()));
        done += pad;
      }
      curLba += Secs(f.size);
    }

    if (curLba != toc_) return E_FAIL;
    RINOK(cb->SetCompleted(&done));
    return S_OK;
  }
};