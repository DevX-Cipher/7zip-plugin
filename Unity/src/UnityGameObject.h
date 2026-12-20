#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <string>
#include <vector>
#include "UnityMesh.h"  

namespace NUnity {
  template <class TRead, class TEntry>
  inline void DescribeGameObjects(const TRead& read, std::vector<TEntry>& entries, bool big)
  {
    struct CComp { uint32_t file; int64_t id; };
    struct CGo
    {
      std::string name, tag;
      uint32_t layer = 0;
      bool active = true;
      std::vector<CComp> comps;
    };
    struct CTr
    {
      int64_t go = 0, father = 0;
      float pos[3] = {}, rot[4] = {}, scale[3] = {};
      uint32_t children = 0;
      bool ok = false;
    };

    auto load = [&](const TEntry& e) {
      std::vector<uint8_t> data(e.size <= (1u << 20) ? (size_t)e.size : 0);
      if (!data.empty() && !read(e.offset, data.data(), data.size()))
        data.clear();
      return data;
      };
    auto clean = [](std::string s) {
      s = s.substr(0, 128);
      for (char& ch : s)
        if ((uint8_t)ch < 32 || strchr("\\/:*?\"<>|", ch))
          ch = '_';
      return s;
      };
    auto isTransform = [](const TEntry& e) { return e.classId == 4 || e.classId == 224; };

    std::map<int64_t, size_t> byId;
    for (size_t i = 0; i < entries.size(); i++)
      if (entries[i].classId != 0 && !entries[i].isText)
        byId[entries[i].pathId] = i;

    std::map<int64_t, CGo> gos;
    for (const TEntry& e : entries)
    {
      if (e.classId != 1) continue;
      const std::vector<uint8_t> data = load(e);
      if (data.size() < 8) continue;
      CData c(data.data(), data.size(), big);
      CGo g;
      const uint32_t n = c.U32();
      if (!c.ok || n > data.size() / 12) continue;
      for (uint32_t i = 0; i < n && c.ok; i++)
      {
        CComp k;
        k.file = c.U32();
        k.id = (int64_t)c.U64();
        g.comps.push_back(k);
      }
      g.layer = c.U32();
      g.name = c.Str();
      const uint8_t* tag = c.Take(2);
      const unsigned tagId = tag ? GetUInt(tag, 2, big) : 0;
      g.active = c.U8() != 0;
      if (!c.ok) continue;
      g.tag = (tagId == 0 || tagId == 0xFFFF) ? "Untagged" : "tag#" + std::to_string(tagId);
      gos[e.pathId] = g;
    }

    std::map<int64_t, CTr> transforms;
    auto transform = [&](int64_t id) -> const CTr& {
      const auto cached = transforms.find(id);
      if (cached != transforms.end()) return cached->second;
      CTr t;
      const auto it = byId.find(id);
      if (it != byId.end() && isTransform(entries[it->second]))
      {
        const std::vector<uint8_t> data = load(entries[it->second]);
        CData c(data.data(), data.size(), big);
        auto f = [&]() { const uint32_t u = c.U32(); float v; memcpy(&v, &u, 4); return v; };
        c.U32();                                   
        t.go = (int64_t)c.U64();
        for (float& v : t.rot) v = f();
        for (float& v : t.pos) v = f();
        for (float& v : t.scale) v = f();
        t.children = c.U32();
        c.Take((uint64_t)t.children * 12);
        const uint32_t file = c.U32();
        const int64_t father = (int64_t)c.U64();
        t.father = file ? 0 : father;
        t.ok = c.ok;
      }
      return transforms[id] = t;
      };

    auto transformOf = [&](const CGo& g) -> int64_t {
      for (const CComp& k : g.comps)
      {
        if (k.file || !k.id) continue;
        const auto it = byId.find(k.id);
        if (it != byId.end() && isTransform(entries[it->second]))
          return k.id;
      }
      return 0;
      };

    std::vector<TEntry> extra;
    char line[256];
    for (const TEntry& e : entries)
    {
      if (e.classId != 1) continue;
      const auto found = gos.find(e.pathId);
      if (found == gos.end()) continue;
      const CGo& g = found->second;

      std::string text = "GameObject: " + g.name + "\n";
      text += std::string("Active: ") + (g.active ? "true" : "false") + "\n";
      text += "Layer: " + std::to_string(g.layer) + "\n";
      text += "Tag: " + g.tag + "\n";
      text += "PathID: " + std::to_string(e.pathId) + "\n";

      const int64_t trId = transformOf(g);
      if (trId)
      {
        std::string path = g.name;
        int64_t cur = trId;
        for (int depth = 0; depth < 64; depth++)
        {
          const CTr& t = transform(cur);
          if (!t.ok || !t.father) break;
          const CTr& p = transform(t.father);
          const auto pg = gos.find(p.go);
          if (!p.ok || pg == gos.end()) break;
          path = pg->second.name + "/" + path;
          cur = t.father;
        }
        const CTr& t = transform(trId);
        text += "Hierarchy: " + path + "\n";
        if (t.ok)
        {
          snprintf(line, sizeof(line), "LocalPosition: %.6g %.6g %.6g\n", t.pos[0], t.pos[1], t.pos[2]);
          text += line;
          snprintf(line, sizeof(line), "LocalRotation: %.6g %.6g %.6g %.6g\n", t.rot[0], t.rot[1], t.rot[2], t.rot[3]);
          text += line;
          snprintf(line, sizeof(line), "LocalScale: %.6g %.6g %.6g\n", t.scale[0], t.scale[1], t.scale[2]);
          text += line;
          text += "Children: " + std::to_string(t.children) + "\n";
        }
      }

      text += "Components: " + std::to_string(g.comps.size()) + "\n";
      for (const CComp& k : g.comps)
      {
        std::string what = "missing";
        if (k.file) what = "external(file " + std::to_string(k.file) + ")";
        else if (k.id)
        {
          const auto it = byId.find(k.id);
          if (it != byId.end()) what = entries[it->second].type;
        }
        text += "  " + what + " (" + std::to_string(k.id) + ")\n";
      }

      const std::string name = clean(g.name);
      TEntry x;                                     
      x.path = "GameObject/" + (name.empty() ? std::string("GameObject") : name)
        + "_" + std::to_string(e.pathId) + ".txt";
      x.text = text;
      x.isText = true;
      x.size = x.text.size();
      extra.push_back(x);
    }

    entries.insert(entries.end(), extra.begin(), extra.end());
  }
}