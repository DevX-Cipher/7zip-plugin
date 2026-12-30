#pragma once
#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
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