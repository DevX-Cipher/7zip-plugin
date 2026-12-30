#pragma once
#include <ctime>
#include "ps4_pfs.h"

namespace Ps4 {

  inline uint32_t EntryId(const std::string& name) {
    static const std::map<std::string, uint32_t> ids = [] {
      std::map<std::string, uint32_t> m = {
        { ".digests",1 },{ ".entry_keys",0x10 },{ ".image_key",0x20 },{ ".general_digests",0x80 },{ ".metas",0x100 },{ ".entry_names",0x200 },
        { "license.dat",0x400 },{ "license.info",0x401 },{ "nptitle.dat",0x402 },{ "npbind.dat",0x403 },{ "selfinfo.dat",0x404 },
        { "imageinfo.dat",0x406 },{ "target-deltainfo.dat",0x407 },{ "origin-deltainfo.dat",0x408 },{ "psreserved.dat",0x409 },
        { "param.sfo",0x1000 },{ "playgo-chunk.dat",0x1001 },{ "playgo-chunk.sha",0x1002 },{ "playgo-manifest.xml",0x1003 },
        { "pronunciation.xml",0x1004 },{ "pronunciation.sig",0x1005 },{ "pic1.png",0x1006 },{ "pubtoolinfo.dat",0x1007 },
        { "app/playgo-chunk.dat",0x1008 },{ "app/playgo-chunk.sha",0x1009 },{ "app/playgo-manifest.xml",0x100A },
        { "shareparam.json",0x100B },{ "shareoverlayimage.png",0x100C },{ "save_data.png",0x100D },{ "shareprivacyguardimage.png",0x100E },
        { "icon0.png",0x1200 },{ "pic0.png",0x1220 },{ "snd0.at9",0x1240 },{ "changeinfo/changeinfo.xml",0x1260 },
        { "icon0.dds",0x1280 },{ "pic0.dds",0x12A0 },{ "pic1.dds",0x12C0 } };
      char n[64];
      auto two = [&](const char* fmt, int i, uint32_t id) { snprintf(n, sizeof n, fmt, i); m[n] = id; };
      for (int i = 0; i < 31; i++) {
        two("icon0_%02d.png", i, 0x1201 + i); two("icon0_%02d.dds", i, 0x1281 + i);
        two("pic1_%02d.png", i, 0x1241 + i);  two("pic1_%02d.dds", i, 0x12C1 + i);
        two("changeinfo/changeinfo_%02d.xml", i, 0x1261 + i);
        if (i < 10) {
          two("keymap_rp/0%02d.png", i + 1, 0x1600 + i);
        }
        for (int j = 0; j < 10; j++) {
          snprintf(n, sizeof n, "keymap_rp/%02d/0%02d.png", i, j + 1); m[n] = 0x1610 + 16 * i + j;
        }
      }
      for (int i = 0; i < 100; i++) two("trophy/trophy%02d.trp", i, 0x1400 + i);
      return m;
      }();
    auto it = ids.find(name);
    return it == ids.end() ? 0 : it->second;
  }

  inline bool IsEntryName(const std::string& n) { return EntryId(n) != 0; }

  struct Sfo {
    struct Value { uint16_t type; uint32_t len, max; Bytes data; };
    std::map<std::string, Value> v;
    static uint32_t le(const Bytes& b, size_t at, int n) {
      Check(at + n <= b.size(), "bad param.sfo");
      uint32_t r = 0; for (int i = n - 1; i >= 0; i--) r = r << 8 | b[at + i]; return r;
    }

    explicit Sfo(const Bytes& b) {
      Check(b.size() >= 0x14 && memcmp(b.data(), "\0PSF", 4) == 0, "param.sfo has no PSF magic");
      uint32_t keys = le(b, 8, 4), data = le(b, 12, 4), count = le(b, 16, 4);
      for (uint32_t i = 0; i < count; i++) {
        size_t e = 0x14 + 16 * (size_t)i;
        size_t k = keys + le(b, e, 2), d = (size_t)data + le(b, e + 12, 4);
        Value val{ (uint16_t)le(b, e + 2, 2), le(b, e + 4, 4), le(b, e + 8, 4),{} };
        Check(k < b.size() && val.len <= val.max && d + val.len <= b.size(), "bad param.sfo");
        std::string name((const char*)&b[k], strnlen((const char*)&b[k], b.size() - k));
        val.data.assign(b.begin() + d, b.begin() + d + val.len);
        v[name] = val;
      }
    }

    std::string text(const std::string& k) const {
      auto it = v.find(k);
      if (it == v.end()) return "";
      const Bytes& d = it->second.data;
      if (it->second.type == 0x404) { char s[16]; snprintf(s, sizeof s, "0x%08x", le(d, 0, 4)); return s; }
      return std::string(d.begin(), std::find(d.begin(), d.end(), 0));
    }

    Bytes serialize() const {
      size_t keyTable = 0x14 + 16 * v.size(), keySize = 0, dataSize = 0;
      for (auto& kv : v) { keySize += kv.first.size() + 1; dataSize += kv.second.max; }
      size_t dataTable = (keyTable + keySize + 3) / 4 * 4, i = 0, k = 0, d = 0;
      Bytes b(dataTable + dataSize, 0);
      memcpy(&b[0], "\0PSF", 4);
      PutLE(&b[4], 0x101, 4); PutLE(&b[8], keyTable, 4); PutLE(&b[12], dataTable, 4); PutLE(&b[16], v.size(), 4);
      for (auto& kv : v) {
        uint8_t* e = &b[0x14 + 16 * i++];
        PutLE(e, k, 2); PutLE(e + 2, kv.second.type, 2); PutLE(e + 4, kv.second.len, 4);
        PutLE(e + 8, kv.second.max, 4); PutLE(e + 12, d, 4);
        memcpy(&b[keyTable + k], kv.first.data(), kv.first.size());
        memcpy(&b[dataTable + d], kv.second.data.data(), kv.second.data.size());
        k += kv.first.size() + 1; d += kv.second.max;
      }
      return b;
    }
  };

  struct InputFile { std::string path; uint64_t size; Writer write; };

  struct PkgOptions {
    std::string passcode = std::string(32, '0');
    time_t time = 0;
  };

  inline Bytes LicenseDat(const std::string& cid, uint32_t contentType) {
    Bytes b(0x400, 0);
    memcpy(&b[0], "RIF\0", 4); PutBE(&b[4], 1, 2); PutBE(&b[6], 0xFFFF, 2);
    PutBE(&b[16], 1364222275, 8); PutBE(&b[24], INT64_MAX, 8);
    memcpy(&b[32], cid.data(), 36);
    PutBE(&b[80], 0x200, 2); PutBE(&b[82], 0xF, 2); PutBE(&b[84], contentType, 2);
    PutBE(&b[86], contentType == 0x1A ? 3 : 0, 2);
    PutBE(&b[100], 1, 4);
    Bytes id(48, 0); memcpy(id.data(), cid.data(), 36);
    Bytes h = Hash(id);
    memcpy(&b[0x260], h.data(), 16);
    memcpy(&b[0x270], h.data() + 16, 16);
    Aes(Ps4Keys::RifAes, true).encrypt(&b[0x270], 144, &b[0x260]);
    Bytes sig = RifSign(Hash(b.data(), 0x300));
    memcpy(&b[0x300], sig.data(), 256);
    return b;
  }

  inline Bytes ChunkDat(const std::string& cid, uint64_t pkgSize, uint64_t innerSize) {
    Bytes b(416, 0);
    auto put = [&](size_t at, uint64_t v, int n) { PutLE(&b[at], v, n); };
    memcpy(&b[0], "plgo", 4);
    put(8, 1, 2); put(10, 1, 2); put(12, 1, 2); put(14, 1, 2); put(16, 416, 4); put(22, 1, 2);
    memset(&b[32], 0xFF, 32);
    memcpy(&b[64], cid.data(), 36);
    const uint32_t table[16] = { 256,32, 288,2, 304,9, 320,16, 352,32, 384,2, 400,12, 336,16 };
    for (int i = 0; i < 16; i++) put(0xC0 + 4 * i, table[i], 4);
    b[0x100] = 0x80; b[0x102] = 3; put(0x10E, 1, 2); put(0x110, ~0ULL, 8);
    memcpy(&b[0x130], "Chunk #0", 8);
    put(0x148, pkgSize, 8); put(0x158, innerSize, 8);
    b[0x160] = 1; put(0x174, 1, 2); put(0x176, 1, 2);
    memcpy(&b[0x190], "Scenario #0", 11);
    return b;
  }

  inline const char* PlaygoManifest() {
    return "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\r\n"
      "<psproject fmt=\"playgo-manifest\" version=\"0990\">\r\n  <volume>\r\n"
      "    <chunk_info chunk_count=\"1\" scenario_count=\"1\">\r\n      <scenarios default_id=\"0\">\r\n"
      "        <scenario id=\"0\" type=\"sp\" initial_chunk_count=\"1\" label=\"Scenario #0\">0</scenario>\r\n"
      "      </scenarios>\r\n    </chunk_info>\r\n  </volume>\r\n</psproject>\r\n";
  }

  struct Entry {
    uint32_t id; std::string name; Bytes data; Writer write; uint64_t size;
    uint32_t nameOffset = 0, offset = 0;
  };

  inline void BuildPkg(std::vector<InputFile> in, Io& out, const PkgOptions& opt) {
    const uint64_t BODY = 0x2000, CHUNK = 0x10000;
    time_t now = opt.time ? opt.time : time(nullptr);
    Check(opt.passcode.size() == 32, "passcode must be 32 characters");

    Node root; root.dir = true;
    Bytes sfoBytes;
    for (auto& f : in) {
      if (f.path == "sce_sys/param.sfo") {
        Check(f.size > 0 && f.size < 0x100000, "bad param.sfo size");
        struct Mem : Io {
          Bytes b;
          void read(uint64_t, void*, size_t) override {}
          void write(uint64_t at, const void* p, size_t n) override { Check(at + n <= b.size(), "param.sfo overrun"); memcpy(&b[at], p, n); }
        } m;
        m.b.resize((size_t)f.size); f.write(m, 0); sfoBytes = m.b;
      }
      AddFile(root, f.path, f.size, f.write);
    }

    Check(!sfoBytes.empty(), "missing sce_sys/param.sfo");
    Sfo sfo(sfoBytes);
    const std::string cid = sfo.text("CONTENT_ID"), cat = sfo.text("CATEGORY");
    Check(cid.size() == 36, "CONTENT_ID in param.sfo must be 36 characters");
    const bool gd = cat.compare(0, 2, "gd") == 0, gp = cat.compare(0, 2, "gp") == 0;
    Check(gd || gp || cat == "ac", "unsupported CATEGORY (need gd*, gp* or ac)");
    const uint32_t contentType = gd ? 0x1A : gp ? 0x1E : 0x1B;
    const uint32_t contentFlags = 0x08000000 | (gp ? 0x40000000 : 0x02000000);

    Node* sys = root.child(root.dirs, "sce_sys");
    if (gd && !sys->child(sys->files, "keystone")) {
      Bytes ks(32, 0); memcpy(ks.data(), "keystone\x02\x00\x01\x00", 12);
      Bytes hk(Ps4Keys::KeystoneHmac, Ps4Keys::KeystoneHmac + 32), mk(Ps4Keys::KeystoneMac, Ps4Keys::KeystoneMac + 32);
      Bytes fp = Hmac(hk, opt.passcode.data(), 32);
      ks.insert(ks.end(), fp.begin(), fp.end());
      Bytes mac = Hmac(mk, ks.data(), ks.size());
      ks.insert(ks.end(), mac.begin(), mac.end());
      AddFile(root, "sce_sys/keystone", ks.size(), [ks](Io& s, uint64_t at) { s.write(at, ks); });
    }

    const Bytes ekpfs = ComputeKeys(cid, opt.passcode, 1);
    PfsOptions io; io.time = now; io.minBlocks = gd ? 0x55 : 0;
    PfsBuilder inner(root, io);
    Node outerRoot; outerRoot.dir = true;
    AddPfsImage(outerRoot, inner);
    PfsOptions oo; oo.sign = oo.encrypt = true; oo.ekpfs = ekpfs; oo.seed = Bytes(16, 0); oo.time = now;
    PfsBuilder outer(outerRoot, oo);
    const uint64_t pfsSize = outer.size();

    tm t = {};
#ifdef _WIN32
    gmtime_s(&t, &now);
#else
    gmtime_r(&now, &t);
#endif
    char info[200];
    snprintf(info, sizeof info, "c_date=%04d%02d%02d,img0_l0_size=%llu,img0_l1_size=0,img0_sc_ksize=512,img0_pc_ksize=832",
      t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, (unsigned long long)((0x80000 + pfsSize + 0xFFFFF) >> 20));
    Bytes infoB(info, info + strlen(info) + 1), ver(4); PutLE(ver.data(), 0x02890000, 4);
    sfo.v["PUBTOOLINFO"] = { 0x204, (uint32_t)infoB.size(), 0x200, infoB };
    sfo.v["PUBTOOLVER"] = { 0x404, 4, 4, ver };
    const Bytes finalSfo = sfo.serialize();

    std::vector<Entry> e;
    auto add = [&](uint32_t id, const std::string& name, Bytes data) {
      uint64_t n = data.size(); e.push_back({ id, name, std::move(data), nullptr, n });
      };

    {
      Bytes k(2048, 0), id(48, 0); memcpy(id.data(), cid.data(), 36);
      Bytes sd = Hash(id); memcpy(&k[0], sd.data(), 32);
      for (int i = 0; i < 7; i++) {
        Bytes pk = ComputeKeys(cid, opt.passcode, i), dg = Hash(pk);
        for (int j = 0; j < 32; j++) k[32 + 32 * i + j] = dg[j] ^ pk[j];
        Bytes src = i == 0 ? Bytes(opt.passcode.begin(), opt.passcode.end()) : pk;
        Bytes enc = RsaEncryptKey(Ps4Keys::PkgPublic[i], src);
        memcpy(&k[256 + 256 * i], enc.data(), 256);
      }
      add(0x10, "", k);
    }

    add(0x20, "", RsaEncryptKey(Ps4Keys::FakeModulus, ekpfs));
    add(0x80, "", Bytes(0x180, 0));
    add(0x100, "", {});
    add(1, "", {});
    add(0x200, "", {});

    if (gd) {
      add(0x1001, "playgo-chunk.dat", Bytes(416, 0));
      add(0x1002, "playgo-chunk.sha", {});
      const char* m = PlaygoManifest();
      add(0x1003, "playgo-manifest.xml", Bytes(m, m + strlen(m)));
    }

    add(0x400, "", LicenseDat(cid, contentType));
    {
      Bytes l(0x200, 0); memcpy(&l[0], cid.data(), 36); PutBE(&l[68], contentType, 4); PutBE(&l[76], 1, 4);
      add(0x401, "", l);
    }

    add(0x1000, "param.sfo", finalSfo);
    add(0x409, "", Bytes(0x2000, 0));
    for (auto& f : sys->files) {
      uint32_t id = EntryId(f->name);

      if (!id || id == 1 || id == 0x10 || id == 0x20 || id == 0x80 || id == 0x100 || id == 0x200 ||
        id == 0x400 || id == 0x401 || id == 0x409 || id == 0x1000 || (gd && id >= 0x1001 && id <= 0x1003)) continue;
      e.push_back({ id, f->name,{}, f->write, f->size });
    }
    const size_t count = e.size();
    auto find = [&](uint32_t id) -> Entry* { for (auto& x : e) if (x.id == id) return &x; return nullptr; };
    Entry* keys = find(0x10), * image = find(0x20), * general = find(0x80), * metas = find(0x100), * digests = find(1),
      * names = find(0x200), * chunkDat = gd ? find(0x1001) : nullptr, * chunkSha = gd ? find(0x1002) : nullptr;
    metas->size = digests->size = count * 32;

    std::vector<Entry*> sorted;
    for (auto& x : e) sorted.push_back(&x);
    std::sort(sorted.begin(), sorted.end(), [](Entry* a, Entry* b) { return a->name < b->name; });
    names->data = { 0 };
    for (Entry* x : sorted) if (!x->name.empty()) {
      x->nameOffset = (uint32_t)names->data.size();
      names->data.insert(names->data.end(), x->name.begin(), x->name.end());
      names->data.push_back(0);
    }
    names->size = names->data.size();

    auto align = [](uint64_t v, uint64_t a) { return (v + a - 1) / a * a; };
    uint64_t pos = BODY, total = 0;
    for (auto& x : e) total += align(x.size, 16);

    for (auto& x : e) {

      if (&x == chunkSha) {
        uint64_t est = align(BODY + total, 0x80000) + pfsSize;
        est += (est + 16) / CHUNK * 4;
        x.size = est / CHUNK * 4;
      }
      x.offset = (uint32_t)pos;
      pos = align(pos + x.size, 16);
    }
    const uint64_t bodySize = align(pos, 0x80000) - BODY, pfsOffset = BODY + bodySize, pkgSize = pfsOffset + pfsSize;
    if (gd) {
      Check(pkgSize / CHUNK * 4 <= chunkSha->size, "playgo-chunk.sha space too small");
      chunkSha->size = pkgSize / CHUNK * 4;
      chunkSha->data.assign((size_t)chunkSha->size, 0);
      chunkDat->data = ChunkDat(cid, pkgSize, inner.size());
    }

    uint8_t zero = 0; out.write(pkgSize - 1, &zero, 1);
    OffsetIo pfs(out, pfsOffset);
    outer.writeImage(pfs);
    if (gd)
      for (uint64_t i = pfsOffset / CHUNK; i < pkgSize / CHUNK; i++) {
        Bytes h = out.hash(i * CHUNK, CHUNK);
        memcpy(&chunkSha->data[(size_t)i * 4], h.data(), 4);
      }
    const Bytes signedDigest = pfs.hash(0, 0x10000), imageDigest = pfs.hash(0, pfsSize);

    Bytes hdr(0x5A0, 0);
    auto u = [&](size_t at, uint64_t v, int n) { PutBE(&hdr[at], v, n); };
    auto raw = [&](size_t at, const Bytes& b) { memcpy(&hdr[at], b.data(), b.size()); };
    uint64_t mainSize = keys->size + image->size + general->size + metas->size + digests->size;
    memcpy(&hdr[0], "\x7F" "CNT", 4);
    u(0x04, 1, 4); u(0x0C, 0xF, 4); u(0x10, count, 4); u(0x14, 6, 2); u(0x16, count, 2);
    u(0x18, 0x2A80, 4); u(0x1C, mainSize, 4); u(0x20, BODY, 8); u(0x28, bodySize, 8);
    memcpy(&hdr[0x40], cid.data(), 36);
    u(0x70, 0xF, 4); u(0x74, contentType, 4); u(0x78, contentFlags, 4); u(0x7C, gd ? pfsOffset : 0, 4);
    u(0x80, 0x20161020, 4); u(0x84, 0x1738551, 4); u(0x9C, 1, 4);
    u(0x400, 1, 4); u(0x404, 1, 4); u(0x408, 0x80000000000003CCULL, 8);
    u(0x410, pfsOffset, 8); u(0x418, pfsSize, 8); u(0x428, pkgSize, 8); u(0x430, pkgSize, 8);
    u(0x438, 0x10000, 4); u(0x43C, 0xD0000, 4);
    raw(0x440, imageDigest); raw(0x460, signedDigest);

    {
      std::string major = "ATTRIBUTE" + sfo.text("ATTRIBUTE");
      if (sfo.v.count("ATTRIBUTE2")) major += "ATTRIBUTE2" + sfo.text("ATTRIBUTE2");
      for (const char* k : { "CATEGORY", "FORMAT", "PUBTOOLVER" }) major += k + sfo.text(k);
      Bytes majorD = Hash(major.data(), major.size());
      Bytes c(48, 0); memcpy(c.data(), cid.data(), 36);
      uint8_t tmp[8]; PutBE(tmp, 0xF, 4); PutBE(tmp + 4, contentType, 4);
      c.insert(c.end(), tmp, tmp + 8);
      if (gd || !gp || (contentFlags & 0x02000000)) c.insert(c.end(), imageDigest.begin(), imageDigest.end());
      c.insert(c.end(), majorD.begin(), majorD.end());
      Sha256 h; h.add(&hdr[0], 64); h.add(&hdr[0x400], 128);
      Bytes content = Hash(c), header = h.finish(), param = Hash(finalSfo);
      Bytes& g = general->data;
      PutBE(&g[0], 0xD256, 2); PutBE(&g[2], 0x100, 2); PutBE(&g[28], 0x6E, 4);
      const Bytes* list[6] = { &content, &imageDigest, &header, nullptr, &majorD, &param };
      for (int i = 0; i < 6; i++) if (list[i]) memcpy(&g[32 + 32 * i], list[i]->data(), 32);
    }

    std::vector<Entry*> byId = sorted;
    std::sort(byId.begin(), byId.end(), [](Entry* a, Entry* b) { return a->id < b->id; });
    metas->data.assign(count * 32, 0);
    digests->data.assign(count * 32, 0);
    for (size_t i = 0; i < count; i++) {
      Entry& x = *byId[i];
      uint32_t f1 = 0, f2 = 0;
      switch (x.id) {
      case 1: case 0x200: f1 = 0x40000000; break;
      case 0x10: case 0x80: case 0x100: f1 = 0x60000000; break;
      case 0x20: f1 = 0xE0000000; f2 = 3 << 12; break;
      case 0x400: f1 = 0x80000000; f2 = 3 << 12; break;
      case 0x401: f1 = 0x80000000; f2 = 2 << 12; break;
      }
      const uint32_t m[6] = { x.id, x.nameOffset, f1, f2, x.offset, (uint32_t)x.size };
      for (int k = 0; k < 6; k++) PutBE(&metas->data[i * 32 + 4 * k], m[k], 4);
    }

    for (size_t i = 0; i < count; i++) {
      Entry& x = *byId[i];
      uint8_t* meta = &metas->data[i * 32];
      if (meta[8] & 0x80) {
        Bytes seed(meta, meta + 32), k = ComputeKeys(cid, opt.passcode, (meta[14] & 0xF0) >> 4);
        seed.insert(seed.end(), k.begin(), k.end());
        Bytes ivKey = Hash(seed);
        Aes(&ivKey[16], true).encrypt(x.data.data(), x.data.size(), ivKey.data());
      }

      if (x.write) x.write(out, x.offset); else out.write(x.offset, x.data);
    }

    for (size_t i = 1; i < count; i++) {
      Bytes h = out.hash(byId[i]->offset, byId[i]->size);
      memcpy(&digests->data[i * 32], h.data(), 32);
    }
    out.write(digests->offset, digests->data);

    raw(0x160, out.hash(BODY, bodySize));
    raw(0x140, Hash(digests->data));
    {
      Sha256 a, b;
      auto put = [&](Sha256& s, Entry* x, size_t n) { Bytes d = out.get(x->offset, n); s.add(d.data(), d.size()); };
      for (Entry* x : { keys, image, general, metas, digests }) put(a, x, (size_t)x->size);
      for (Entry* x : { keys, image, general }) put(b, x, (size_t)x->size);
      put(b, metas, 6 * 32);
      raw(0x100, a.finish()); raw(0x120, b.finish());
    }
    out.write(0, hdr);
    out.write(0xFE0, out.hash(0, 0xFE0));
    out.write(0x1000, RsaEncryptKey(Ps4Keys::PkgPublic[3], out.hash(0, 0x1000)));
  }
}