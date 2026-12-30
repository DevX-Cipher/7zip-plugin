#pragma once
#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include "ps4_crypto.h"

namespace Ps4 {
  struct Io {
    virtual ~Io() {}
    virtual void read(uint64_t at, void* p, size_t n) = 0;
    virtual void write(uint64_t at, const void* p, size_t n) = 0;
    void write(uint64_t at, const Bytes& b) { write(at, b.data(), b.size()); }
    Bytes get(uint64_t at, size_t n) { Bytes b(n); read(at, b.data(), n); return b; }
    Bytes hash(uint64_t at, uint64_t n) {
      Sha256 s; Bytes b(1 << 20);
      while (n) { size_t c = (size_t)std::min<uint64_t>(n, b.size()); read(at, b.data(), c); s.add(b.data(), c); at += c; n -= c; }
      return s.finish();
    }
  };

  class FileIo : public Io {
    FILE* f;
    void seek(uint64_t at) {
#ifdef _WIN32
      Check(_fseeki64(f, (long long)at, SEEK_SET) == 0, "seek failed");
#else
      Check(fseeko(f, (off_t)at, SEEK_SET) == 0, "seek failed");
#endif
    }
  public:
    explicit FileIo(FILE* file) : f(file) { Check(f != nullptr, "cannot create work file"); }
    ~FileIo() { fclose(f); }
    void read(uint64_t at, void* p, size_t n) override { seek(at); Check(fread(p, 1, n, f) == n, "read failed"); }
    void write(uint64_t at, const void* p, size_t n) override { seek(at); Check(fwrite(p, 1, n, f) == n, "write failed (disk full?)"); }
  };

  struct OffsetIo : Io {
    Io& base; uint64_t off;
    OffsetIo(Io& b, uint64_t o) : base(b), off(o) {}
    void read(uint64_t at, void* p, size_t n) override { base.read(off + at, p, n); }
    void write(uint64_t at, const void* p, size_t n) override { base.write(off + at, p, n); }
  };

  struct Dirent {
    uint32_t ino; int type; std::string name;
    uint32_t size() const { return uint32_t((name.size() + 17 + 7) / 8 * 8); }
    Bytes bytes() const {
      Bytes b(size(), 0);
      PutLE(&b[0], ino, 4); PutLE(&b[4], type, 4); PutLE(&b[8], name.size(), 4); PutLE(&b[12], b.size(), 4);
      memcpy(&b[16], name.data(), name.size());
      return b;
    }
  };

  struct Inode {
    uint32_t number = 0, flags = 0, blocks = 0;
    uint16_t mode = 0, nlink = 1;
    int64_t size = 0, csize = 0, time = 0;
    int32_t db[12] = {};

    Bytes bytes(int kind) const {
      Bytes b(kind == 0 ? 0xA8 : kind == 1 ? 0x2C8 : 0x310, 0);
      PutLE(&b[0], mode, 2); PutLE(&b[2], nlink, 2); PutLE(&b[4], flags, 4);
      PutLE(&b[8], size, 8); PutLE(&b[16], csize, 8);
      for (int i = 0; i < 4; i++) PutLE(&b[24 + 8 * i], time, 8);
      PutLE(&b[0x60], blocks, 4);
      for (int i = 0; i < 12; i++) {
        if (kind == 0) PutLE(&b[0x64 + 4 * i], (uint32_t)db[i], 4);
        else if (kind == 1) PutLE(&b[0x64 + 36 * i + 32], (uint32_t)db[i], 4);
        else PutLE(&b[0x68 + 40 * i + 32], (uint64_t)(int64_t)db[i], 8);
      }
      return b;
    }
  };

  using Writer = std::function<void(Io&, uint64_t)>;
  struct Node {
    std::string name; Node* parent = nullptr; Inode ino; bool dir = false;
    uint64_t size = 0, csize = 0; bool compress = false; Writer write;
    std::vector<std::unique_ptr<Node>> dirs, files;
    std::vector<Dirent> ents;
    std::string path() const { return parent ? parent->path() + "/" + name : ""; }
    Node* child(std::vector<std::unique_ptr<Node>>& v, const std::string& n) {
      for (auto& c : v) if (c->name == n) return c.get();
      return nullptr;
    }
    Node* add(std::vector<std::unique_ptr<Node>>& v, const std::string& n) {
      auto p = std::make_unique<Node>(); p->name = n; p->parent = this;
      v.push_back(std::move(p)); return v.back().get();
    }
  };

  inline Node* AddFile(Node& root, const std::string& path, uint64_t size, Writer w) {
    Node* d = &root; size_t from = 0, slash;
    while ((slash = path.find('/', from)) != std::string::npos) {
      std::string n = path.substr(from, slash - from);
      Node* c = d->child(d->dirs, n);
      if (!c) { c = d->add(d->dirs, n); c->dir = true; }
      d = c; from = slash + 1;
    }
    std::string n = path.substr(from);
    for (unsigned char ch : path) Check(ch >= 0x20 && ch < 0x80, "PFS names must be ASCII");
    Check(!n.empty() && n.size() <= 255 && !d->child(d->files, n), "empty, long or duplicate file name");
    Node* f = d->add(d->files, n); f->size = f->csize = size; f->write = std::move(w);
    return f;
  }

  inline void AllDirs(Node& d, std::vector<Node*>& out) {
    for (auto& c : d.dirs) out.push_back(c.get());
    for (auto& c : d.dirs) AllDirs(*c, out);
  }

  inline bool IsEntryName(const std::string& n);

  struct PfsOptions { bool sign = false, encrypt = false; Bytes ekpfs, seed; int64_t time = 0; uint32_t minBlocks = 0; };

  class PfsBuilder {
    static const uint32_t BS = 0x10000, RX = 0x16D, DIR = 0x4000, FIL = 0x8000;
    static const uint32_t READONLY = 0x10, INTERNAL = 0x20000, COMPRESSED = 0x1;
    struct Sig { uint64_t block, at; uint32_t size; };

    Node& root; PfsOptions o;
    std::vector<Node*> dirs, files, nodes;
    std::vector<Inode*> inodes;
    Inode superIno, fptIno, crIno, inodeSig;
    std::vector<Dirent> superEnts;
    Bytes fpt, collisions;
    std::vector<Sig> dataSigs, finalSigs;
    uint64_t nd = 1, dinodeBlocks = 0, emptyBlock = 4;

    static uint64_t ceil(uint64_t a, uint64_t b) { return (a + b - 1) / b; }

    static uint32_t pathHash(const std::string& s) {
      uint32_t h = 0;
      for (unsigned char c : s) h = (c >= 'a' && c <= 'z' ? c - 32 : c) + 31 * h;
      return h;
    }

    Inode make(uint32_t mode, uint32_t number, uint32_t flags) {
      Inode i; i.mode = (uint16_t)(mode | RX); i.number = number; i.time = o.time; i.blocks = 1;
      i.flags = flags | (o.sign ? 0x4 | 0x8 : 0);
      return i;
    }

    static uint64_t dirSize(const Node& d) {
      uint64_t pos = 0;
      for (auto& e : d.ents) { pos += e.size(); if (pos % BS > BS - 280) pos = ceil(pos, BS) * BS; }
      return pos;
    }

    uint64_t nodeSize(const Node* n) const { return n->dir ? dirSize(*n) : n->size; }

    void setup() {
      AllDirs(root, dirs);
      std::vector<Node*> owners{ &root };
      owners.insert(owners.end(), dirs.begin(), dirs.end());
      for (Node* d : owners)
        for (auto& f : d->files)
          if (d->name != "sce_sys" || !IsEntryName(f->name)) files.push_back(f.get());
      auto byPath = [](Node* a, Node* b) { return a->path() < b->path(); };
      std::vector<Node*> sortedDirs = dirs, sortedFiles = files;
      std::sort(sortedDirs.begin(), sortedDirs.end(), byPath);
      std::sort(sortedFiles.begin(), sortedFiles.end(), byPath);
      nodes = sortedDirs;
      nodes.insert(nodes.end(), files.begin(), files.end());

      std::map<uint32_t, std::vector<Node*>> hashes;
      for (Node* n : nodes) hashes[pathHash(n->path())].push_back(n);
      bool collide = hashes.size() != nodes.size();

      uint32_t num = 0;
      superIno = make(DIR, num++, INTERNAL | READONLY); superIno.size = superIno.csize = BS;
      fptIno = make(FIL, num++, INTERNAL | READONLY);
      inodes = { &superIno, &fptIno };
      if (collide) { crIno = make(FIL, num++, INTERNAL | READONLY); inodes.push_back(&crIno); }
      root.ino = make(DIR, num++, READONLY); root.ino.size = root.ino.csize = BS; root.ino.nlink = 3;
      root.name = "uroot"; root.dir = true;
      superEnts = { { fptIno.number, 2, "flat_path_table" } };
      if (collide) superEnts.push_back({ crIno.number, 2, "collision_resolver" });
      superEnts.push_back({ root.ino.number, 3, "uroot" });
      root.ents = { { root.ino.number, 4, "." },{ root.ino.number, 5, ".." } };
      if (o.sign) { superIno.flags &= ~READONLY; fptIno.flags &= ~READONLY; root.ino.flags &= ~READONLY; }

      inodes.push_back(&root.ino);
      for (Node* d : sortedDirs) {
        d->ino = make(DIR, (uint32_t)inodes.size(), READONLY); d->ino.size = BS; d->ino.nlink = 2;
        d->ents = { { d->ino.number, 4, "." },{ d->parent->ino.number, 5, ".." } };
        d->parent->ents.push_back({ d->ino.number, 3, d->name });
        d->parent->ino.nlink++;
        inodes.push_back(&d->ino);
      }
      for (Node* f : sortedFiles) {
        f->ino = make(FIL, (uint32_t)inodes.size(), READONLY | (f->compress ? COMPRESSED : 0));
        f->ino.size = f->size; f->ino.csize = f->csize; f->ino.blocks = (uint32_t)ceil(f->size, BS);
        if (o.sign) f->ino.flags &= ~READONLY;
        f->parent->ents.push_back({ f->ino.number, 2, f->name });
        inodes.push_back(&f->ino);
      }

      uint32_t colOffset = 0;
      for (auto& kv : hashes) {
        uint32_t value;
        if (kv.second.size() == 1) value = kv.second[0]->ino.number | (kv.second[0]->dir ? 0x20000000u : 0);
        else {
          value = 0x80000000u | colOffset;
          for (Node* n : kv.second) {
            Bytes e = Dirent{ n->ino.number, n->dir ? 3 : 2, n->path() }.bytes();
            collisions.insert(collisions.end(), e.begin(), e.end());
            colOffset += (uint32_t)e.size();
          }
          collisions.insert(collisions.end(), 0x18, 0); colOffset += 0x18;
        }
        uint8_t pair[8]; PutLE(pair, kv.first, 4); PutLE(pair + 4, value, 4);
        fpt.insert(fpt.end(), pair, pair + 8);
      }
      nodes.insert(nodes.begin(), &root);
      layout();
    }

    uint64_t inodeOffset(uint32_t number, int db = 0) const { return BS + 0x2C8ull * number + 0x64 + 36 * db; }

    uint64_t indirectCount(uint64_t size) const {
      const uint64_t per = BS / 36;
      uint64_t blocks = ceil(size, BS), ib = 0;
      if (blocks > 12) { blocks -= 12; ib++; }
      if (blocks > per) { blocks -= per; ib += 1 + ceil(blocks, per); }
      return ib;
    }

    void layout() {
      const int isize = o.sign ? 0x2C8 : 0xA8;
      dinodeBlocks = ceil(inodes.size(), BS / isize);
      inodeSig.nlink = 1; inodeSig.time = o.time; inodeSig.flags = o.sign ? 0 : READONLY;
      inodeSig.blocks = (uint32_t)dinodeBlocks;
      inodeSig.size = inodeSig.csize = dinodeBlocks * BS;
      fptIno.size = fptIno.csize = fpt.size();
      fptIno.blocks = (uint32_t)ceil(fpt.size(), BS);
      auto place = [&](Node* n) {
        uint64_t blocks = ceil(nodeSize(n), BS);
        n->ino.db[0] = (int32_t)nd;
        n->ino.blocks = (uint32_t)blocks;
        n->ino.size = n->dir ? blocks * BS : n->size;
        if (n->ino.csize == 0) n->ino.csize = n->ino.size;
        return blocks;
        };

      if (o.sign) {
        finalSigs.push_back({ 0, 0x380, 0x5A0 });
        for (uint64_t i = 0; i < dinodeBlocks; i++) {
          Check(i < 12, "too many inodes for a signed image");
          inodeSig.db[i] = int32_t(1 + i);
          finalSigs.push_back({ 1 + i, 0xB8 + 36 * i, BS });
        }

        nd += dinodeBlocks;
        superIno.db[0] = int32_t(dinodeBlocks + 1);
        finalSigs.push_back({ dinodeBlocks + 1, inodeOffset(superIno.number), BS });
        nd += superIno.blocks;
        fptIno.db[0] = superIno.db[0] + 1;
        finalSigs.push_back({ (uint64_t)fptIno.db[0], inodeOffset(fptIno.number), BS });
        for (uint32_t i = 1; i < fptIno.blocks && i < 12; i++) {
          fptIno.db[i] = (int32_t)nd++;
          finalSigs.push_back({ (uint64_t)fptIno.db[0], inodeOffset(fptIno.number, i), BS });
        }

        nd++;
        emptyBlock = nd++;
        uint64_t ib = nd;
        for (Node* n : nodes) nd += indirectCount(nodeSize(n));
        const uint64_t per = BS / 36;
        for (Node* n : nodes) {
          uint64_t blocks = place(n);
          for (uint64_t i = 0; i < blocks && i < 12; i++)
            dataSigs.push_back({ nd++, inodeOffset(n->ino.number, (int)i), BS });
          if (blocks > 12) {
            finalSigs.push_back({ ib, inodeOffset(n->ino.number, 12), BS });
            for (uint64_t i = 12, p = 0; i < blocks && i < 12 + per; i++, p += 36)
              dataSigs.push_back({ nd++, ib * BS + p, BS });
            ib++;
          }
          if (blocks > 12 + per) {
            uint64_t done = 12 + per, first = ib;
            finalSigs.push_back({ ib, inodeOffset(n->ino.number, 13), BS });
            for (uint64_t i = 0; i < per && done < blocks; i++) {
              ++ib;
              finalSigs.push_back({ ib, first * BS + i * 36, BS });
              for (uint64_t j = 0; j < per && done < blocks; j++, done++)
                dataSigs.push_back({ nd++, ib * BS + j * 36, BS });
            }
          }
        }
      }
      else {
        inodeSig.db[0] = (int32_t)nd++;
        for (uint64_t i = 1; i < dinodeBlocks; i++) { if (i < 12) inodeSig.db[i] = -1; nd++; }
        superIno.db[0] = (int32_t)nd; nd += superIno.blocks;
        fptIno.db[0] = (int32_t)nd++;
        for (uint32_t i = 1; i < fptIno.blocks && i < 12; i++) fptIno.db[i] = (int32_t)nd++;
        if (collisions.empty()) nd++;
        else {
          crIno.db[0] = (int32_t)nd++;
          crIno.size = crIno.csize = collisions.size();
          crIno.blocks = (uint32_t)ceil(collisions.size(), BS);
          for (uint32_t i = 1; i < crIno.blocks && i < 12; i++) crIno.db[i] = (int32_t)nd++;
        }
        for (Node* n : nodes) {
          uint64_t blocks = place(n);
          for (uint64_t i = 1; i < blocks && i < 12; i++) n->ino.db[i] = -1;
          nd += blocks;
        }
      }
      nd = std::max<uint64_t>(nd, o.minBlocks);
    }

    void writeData(Io& s) {
      Bytes h(0x400, 0);
      PutLE(&h[0], 1, 8); PutLE(&h[8], 20130315, 8);
      h[0x1A] = 1;
      PutLE(&h[0x1C], 8 | (o.sign ? 1 : 0) | (o.encrypt ? 4 : 0), 2);
      PutLE(&h[0x20], BS, 4); PutLE(&h[0x28], 1, 8); PutLE(&h[0x30], inodes.size(), 8);
      PutLE(&h[0x38], nd, 8); PutLE(&h[0x40], dinodeBlocks, 8);
      Bytes sig = inodeSig.bytes(2);
      memcpy(&h[0x50], sig.data(), sig.size());
      if (o.sign || o.encrypt) { PutLE(&h[0x36C], 1, 4); memcpy(&h[0x370], o.seed.data(), 16); }
      else PutLE(&h[0x368], 1, 4);
      s.write(0, h);

      const int isize = o.sign ? 0x2C8 : 0xA8;
      uint64_t pos = BS;
      for (Inode* i : inodes) {
        s.write(pos, i->bytes(o.sign ? 1 : 0)); pos += isize;
        if (pos % BS > BS - isize) pos = ceil(pos, BS) * BS;
      }

      auto ents = [&](uint64_t at, const std::vector<Dirent>& list) {
        for (auto& e : list) {
          s.write(at, e.bytes()); at += e.size();
          if (at % BS > BS - 280) at = ceil(at, BS) * BS;
        }
        };

      ents(BS * (dinodeBlocks + 1), superEnts);
      s.write((uint64_t)fptIno.db[0] * BS, fpt);
      if (!collisions.empty()) s.write((uint64_t)crIno.db[0] * BS, collisions);
      for (Node* n : nodes) {
        uint64_t at = (uint64_t)n->ino.db[0] * BS;
        if (n->dir) ents(at, n->ents);
        else if (n->size) n->write(s, at);
      }
    }

  public:
    PfsBuilder(Node& r, const PfsOptions& opt) : root(r), o(opt) { setup(); }
    uint64_t size() const { return nd * BS; }

    void writeImage(Io& s) {
      writeData(s);
      if (o.sign) {
        Bytes key = PfsKey(o.ekpfs, o.seed, 2);
        auto sign = [&](const std::vector<Sig>& v) {
          for (auto it = v.rbegin(); it != v.rend(); ++it) {
            Bytes d = s.get(it->block * BS, it->size), mac = Hmac(key, d.data(), d.size());
            uint8_t num[4]; PutLE(num, it->block, 4);
            s.write(it->at, mac); s.write(it->at + 32, num, 4);
          }
          };
        sign(dataSigs); sign(finalSigs);
      }

      if (o.encrypt) {
        Bytes k = PfsKey(o.ekpfs, o.seed, 1);
        Aes tweak(k.data(), false), data(k.data() + 16, false);
        Bytes buf(BS), mask(0x1000);
        for (uint64_t block = 1; block < nd; block++) {
          if (block == emptyBlock) continue;
          s.read(block * BS, buf.data(), BS);
          for (int sec = 0; sec < 16; sec++) {
            uint8_t t[16] = {}; PutLE(t, block * 16 + sec, 8);
            tweak.encrypt(t, 16);
            for (int i = 0; i < 0x1000; i += 16) {
              memcpy(&mask[i], t, 16);
              int carry = 0;
              for (int b = 0; b < 16; b++) { int next = t[b] >> 7; t[b] = uint8_t(t[b] << 1 | carry); carry = next; }
              if (carry) t[0] ^= 0x87;
            }
            uint8_t* p = &buf[sec * 0x1000];
            for (int i = 0; i < 0x1000; i++) p[i] ^= mask[i];
            data.encrypt(p, 0x1000);
            for (int i = 0; i < 0x1000; i++) p[i] ^= mask[i];
          }
          s.write(block * BS, buf);
        }
      }
    }
  };

  inline void AddPfsImage(Node& root, PfsBuilder& inner) {
    const uint64_t BS = 0x10000, size = inner.size(), blocks = size / BS;
    uint64_t table = 8 + blocks * 8;
    uint64_t header = BS + (table > 0xFC00 ? (table - 0xFC00 + 0xFFFF) / BS * BS : 0);
    Node* f = AddFile(root, "pfs_image.dat", size + header, [&inner, header, blocks, BS](Io& s, uint64_t at) {
      Bytes h(0x400 + (size_t)(blocks + 1) * 8, 0);
      memcpy(&h[0], "PFSC", 4); PutLE(&h[8], 6, 4); PutLE(&h[12], BS, 4); PutLE(&h[16], BS, 8);
      PutLE(&h[24], 0x400, 8); PutLE(&h[32], header, 8); PutLE(&h[40], blocks * BS, 8);
      for (uint64_t i = 0; i <= blocks; i++) PutLE(&h[0x400 + i * 8], header + i * BS, 8);
      s.write(at, h);
      OffsetIo o(s, at + header);
      inner.writeImage(o);
      });
    f->csize = size; f->compress = true;
  }
}

#ifdef _WIN32
inline bool DerivePfsKeys(const char* contentId, const char* passcode,
  const uint8_t* seed, bool newCrypt, uint8_t* dataKey, uint8_t* tweakKey) {
  try {
    Ps4::Bytes ekpfs = Ps4::ComputeKeys(std::string(contentId, 36), std::string(passcode, 32), 1);
    Ps4::Bytes s(seed, seed + 16);
    if (newCrypt) ekpfs = Ps4::Hmac(ekpfs, s.data(), s.size());
    Ps4::Bytes k = Ps4::PfsKey(ekpfs, s, 1);
    memcpy(tweakKey, k.data(), 16);
    memcpy(dataKey, k.data() + 16, 16);
    return true;
  }
  catch (const std::exception&) { return false; }
}

class XtsDecryptor {
  std::unique_ptr<Ps4::Aes> data, tweak;
public:
  bool Init(const uint8_t* dk, const uint8_t* tk) {
    try {
      data = std::make_unique<Ps4::Aes>(dk, false);
      tweak = std::make_unique<Ps4::Aes>(tk, false);
      return true;
    }
    catch (const std::exception&) { return false; }
  }

  bool DecryptSector(uint8_t* p, uint64_t num) {   
    int n = 0;
    while (n < 0x1000 && !p[n]) n++;
    if (n == 0x1000) return true;
    try {
      uint8_t t[16] = {}, mask[0x1000];
      Ps4::PutLE(t, num, 8);
      tweak->encrypt(t, 16);
      for (int i = 0; i < 0x1000; i += 16) {
        memcpy(mask + i, t, 16);
        int carry = 0;
        for (int b = 0; b < 16; b++) {
          int next = t[b] >> 7;
          t[b] = uint8_t((t[b] << 1) | carry);
          carry = next;
        }
        if (carry) t[0] ^= 0x87;
      }
      for (int i = 0; i < 0x1000; i++) p[i] ^= mask[i];
      data->decrypt(p, 0x1000);
      for (int i = 0; i < 0x1000; i++) p[i] ^= mask[i];
      return true;
    }
    catch (const std::exception&) { return false; }
  }
};

// =====================================================================
// Reading
// =====================================================================
namespace PS4Pfs {
  using Reader = std::function<void(uint64_t, void*, size_t)>;
  struct Source { IInStream* stream = nullptr; };
  struct Entry { std::string path; uint64_t size = 0; bool dir = false; Reader read; };

  inline void Need(bool ok) { if (!ok) throw std::runtime_error("bad PFS data"); }

  inline uint64_t LE(const uint8_t* p, int n) {
    uint64_t v = 0; while (n--) v = (v << 8) | p[n]; return v;
  }

  // read any range through a one-block cache
  inline Reader Blocked(size_t bs, std::function<void(uint64_t, uint8_t*)> load) {
    auto buf = std::make_shared<std::vector<uint8_t>>(bs);
    auto cur = std::make_shared<uint64_t>(~0ULL);
    return [=](uint64_t at, void* out, size_t n) {
      uint8_t* o = (uint8_t*)out;
      while (n) {
        uint64_t b = at / bs;
        if (b != *cur) { *cur = ~0ULL; load(b, buf->data()); *cur = b; }
        size_t off = (size_t)(at % bs), c = bs - off < n ? bs - off : n;
        memcpy(o, buf->data() + off, c);
        o += c; at += c; n -= c;
      }
      };
  }

  inline Reader OuterImage(std::shared_ptr<Source> src, uint64_t base, uint64_t size,
    bool enc, const uint8_t* dk, const uint8_t* tk) {
    auto xts = std::make_shared<XtsDecryptor>();
    if (enc) Need(xts->Init(dk, tk));
    return Blocked(0x1000, [=](uint64_t sec, uint8_t* p) {
      Need((sec + 1) * 0x1000 <= size);
      size_t n = 0x1000;
      Need(SUCCEEDED(src->stream->Seek(base + sec * 0x1000, STREAM_SEEK_SET, nullptr)));
      Need(ReadStream(src->stream, p, &n) == S_OK && n == 0x1000);
      if (enc && sec >= 16) Need(xts->DecryptSector(p, sec));
      });
  }

  // small zlib/deflate decoder for compressed PFSC blocks
  struct Inflate {
    const uint8_t* in; size_t len, pos = 0; uint32_t acc = 0; int cnt = 0;
    uint32_t bits(int n) {
      while (cnt < n) { Need(pos < len); acc |= (uint32_t)in[pos++] << cnt; cnt += 8; }
      uint32_t v = acc & ((1u << n) - 1); acc >>= n; cnt -= n; return v;
    }
    struct Huff {
      int count[16] = {}, sym[288] = {};
      void build(const uint8_t* l, int n) {
        int off[16] = {};
        memset(count, 0, sizeof(count));
        for (int i = 0; i < n; i++) count[l[i]]++;
        for (int i = 1; i < 15; i++) off[i + 1] = off[i] + count[i];
        for (int i = 0; i < n; i++) if (l[i]) sym[off[l[i]]++] = i;
      }
    };
    int decode(const Huff& h) {
      int code = 0, first = 0, index = 0;
      for (int l = 1; l < 16; l++) {
        code |= bits(1);
        if (code - first < h.count[l]) return h.sym[index + code - first];
        index += h.count[l]; first = (first + h.count[l]) << 1; code <<= 1;
      }
      Need(false); return 0;
    }
    void run(uint8_t* out, size_t size) {
      static const int lb[29] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
      static const int le[29] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
      static const int db[30] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
      static const int de[30] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
      static const int order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
      size_t o = 0; uint32_t last = 0;
      bits(16);   // zlib header
      while (!last) {
        last = bits(1);
        uint32_t type = bits(2);
        if (type == 0) {
          acc = 0; cnt = 0;
          uint32_t n = bits(16); bits(16);
          Need(o + n <= size && pos + n <= len);
          memcpy(out + o, in + pos, n); o += n; pos += n;
          continue;
        }
        Need(type < 3);
        uint8_t l[320] = {};
        int nl = 288, nd = 30;
        if (type == 1) {
          for (int i = 0; i < 288; i++) l[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
          for (int i = 0; i < 30; i++) l[288 + i] = 5;
        }
        else {
          nl = bits(5) + 257; nd = bits(5) + 1;
          int nc = bits(4) + 4;
          uint8_t cl[19] = {};
          for (int i = 0; i < nc; i++) cl[order[i]] = (uint8_t)bits(3);
          Huff c; c.build(cl, 19);
          for (int i = 0; i < nl + nd;) {
            int s = decode(c);
            if (s < 16) { l[i++] = (uint8_t)s; continue; }
            uint8_t v = 0; int rep;
            if (s == 16) { Need(i > 0); v = l[i - 1]; rep = bits(2) + 3; }
            else rep = s == 17 ? bits(3) + 3 : bits(7) + 11;
            Need(i + rep <= nl + nd);
            while (rep--) l[i++] = v;
          }
        }
        Huff lit, dist; lit.build(l, nl); dist.build(l + nl, nd);
        for (;;) {
          int s = decode(lit);
          if (s == 256) break;
          if (s < 256) { Need(o < size); out[o++] = (uint8_t)s; continue; }
          s -= 257; Need(s < 29);
          size_t n = lb[s] + bits(le[s]);
          int d = decode(dist); Need(d < 30);
          size_t back = db[d] + bits(de[d]);
          Need(back <= o && o + n <= size);
          for (; n; n--, o++) out[o] = out[o - back];
        }
      }
      Need(o == size);
    }
  };

  inline Reader Pfsc(Reader base) {
    uint8_t h[0x30];
    base(0, h, sizeof(h));
    Need(!memcmp(h, "PFSC", 4));
    size_t bs = (size_t)LE(h + 0x0C, 4);
    uint64_t table = LE(h + 0x18, 8), total = LE(h + 0x28, 8);
    Need(bs >= 0x1000 && bs <= 0x200000);
    return Blocked(bs, [=](uint64_t b, uint8_t* p) {
      Need(b * bs < total);
      uint8_t t[16];
      base(table + b * 8, t, 16);
      uint64_t a = LE(t, 8), n = LE(t + 8, 8) - a;
      if (n == bs) base(a, p, bs);
      else if (n > bs) memset(p, 0, bs);
      else {
        std::vector<uint8_t> z((size_t)n);
        base(a, z.data(), z.size());
        Inflate inf{ z.data(), z.size() };
        inf.run(p, bs);
      }
      });
  }

  class Pfs {
    Reader img;
    uint64_t bs = 0, count = 0;
    bool sig = false;

    uint32_t pointer(uint64_t block, uint64_t i) {
      uint8_t p[4];
      img(block * bs + (sig ? i * 36 + 32 : i * 4), p, 4);
      return (uint32_t)LE(p, 4);
    }

  public:
    explicit Pfs(Reader r) : img(r) {
      uint8_t h[0x48];
      img(0, h, sizeof(h));
      Need(LE(h + 8, 8) == 20130315);
      sig = (h[0x1C] & 1) != 0;
      Need(!(h[0x1C] & 2));   // 64-bit inodes not handled
      bs = LE(h + 0x20, 4);
      count = LE(h + 0x30, 8);
      Need(bs >= 0x1000 && bs <= 0x200000 && count < 1000000);
    }

    // returns a reader for one inode's data, and its size
    Reader open(uint32_t ino, uint64_t& size) {
      const uint64_t isize = sig ? 0x2C8 : 0xA8, per = bs / isize;
      Need(ino < count);
      uint8_t n[0x2C8] = {};
      img(bs * (1 + ino / per) + isize * (ino % per), n, (size_t)isize);
      size = LE(n + 8, 8);
      Need(size < (1ULL << 40));
      const uint64_t blocks = (size + bs - 1) / bs, pp = bs / (sig ? 36 : 4);
      auto direct = [&](int i) { return (uint32_t)LE(n + 0x64 + (sig ? i * 36 + 32 : i * 4), 4); };

      auto map = std::make_shared<std::vector<uint32_t>>();
      if (blocks && !sig && (blocks == 1 || direct(1) == 0xFFFFFFFF)) {
        for (uint64_t i = 0; i < blocks; i++) map->push_back(direct(0) + (uint32_t)i);
      }
      else {
        for (int i = 0; i < 12 && map->size() < blocks; i++) map->push_back(direct(i));
        for (uint64_t i = 0; i < pp && map->size() < blocks; i++)
          map->push_back(pointer(direct(12), i));
        for (uint64_t i = 0; i < pp && map->size() < blocks; i++) {
          uint32_t ib = pointer(direct(13), i);
          for (uint64_t j = 0; j < pp && map->size() < blocks; j++)
            map->push_back(pointer(ib, j));
        }
        Need(map->size() == blocks);
      }

      Reader base = img;
      uint64_t b = bs, len = size;
      return [=](uint64_t at, void* out, size_t left) {
        Need(at <= len && left <= len - at);
        uint8_t* o = (uint8_t*)out;
        while (left) {
          size_t off = (size_t)(at % b), c = (size_t)(b - off);
          if (c > left) c = left;
          base((*map)[(size_t)(at / b)] * b + off, o, c);
          o += c; at += c; left -= c;
        }
        };
    }

    void walk(uint32_t ino, const std::string& prefix, std::vector<Entry>& out,
      std::set<uint32_t>& seen) {
      if (!seen.insert(ino).second) return;
      uint64_t size = 0;
      Reader r = open(ino, size);
      Need(size <= 0x4000000);
      std::vector<uint8_t> d((size_t)size);
      if (size) r(0, d.data(), d.size());

      for (size_t p = 0; p + 16 <= d.size();) {
        uint32_t child = (uint32_t)LE(&d[p], 4), type = (uint32_t)LE(&d[p + 4], 4);
        uint32_t len = (uint32_t)LE(&d[p + 8], 4), ent = (uint32_t)LE(&d[p + 12], 4);
        if (!ent) { p = (size_t)((p / bs + 1) * bs); continue; }
        Need(ent >= 16 && p + ent <= d.size() && len <= ent - 16);
        std::string name((const char*)&d[p + 16], len);
        p += ent;
        if (type != 2 && type != 3) continue;
        if (name.empty() || name == "." || name == ".." ||
          name.find_first_of("/\\:") != std::string::npos) continue;

        Entry e;
        e.path = prefix + name;
        e.dir = type == 3;
        if (!e.dir) e.read = open(child, e.size);
        out.push_back(e);
        if (e.dir) walk(child, e.path + "/", out, seen);
      }
    }

    std::vector<Entry> list() {
      std::vector<Entry> out;
      std::set<uint32_t> seen;
      walk(0, "", out, seen);   // inode 0 = super root
      return out;
    }
  };

  inline std::vector<Entry> ListGameFiles(Reader outer) {
    for (const Entry& e : Pfs(outer).list()) {
      if (e.path != "uroot/pfs_image.dat") continue;
      std::vector<Entry> files;
      for (Entry f : Pfs(Pfsc(e.read)).list()) {
        if (f.path.compare(0, 6, "uroot/") != 0) continue;
        f.path.erase(0, 6);
        files.push_back(f);
      }
      return files;
    }
    throw std::runtime_error("inner pfs_image.dat not found");
  }
}
#endif