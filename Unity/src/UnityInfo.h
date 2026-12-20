#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <map>
#include <string>
#include <utility>
#include <vector>
#include "UnityMesh.h"   

namespace NUnity {

  inline std::string SafeName(std::string s)
  {
    s = s.substr(0, 128);
    for (char& ch : s)
      if ((uint8_t)ch < 32 || strchr("\\/:*?\"<>|", ch))
        ch = '_';
    return s;
  }

  inline std::string Fmt(const float* v, unsigned n)
  {
    char buf[64];
    std::string s;
    for (unsigned i = 0; i < n; i++)
    {
      snprintf(buf, sizeof(buf), i ? " %.6g" : "%.6g", v[i]);
      s += buf;
    }
    return s;
  }

  struct CMatTex { std::string slot; uint32_t file = 0; int64_t id = 0; float v[4] = {}; };
  struct CMatColor { std::string name; float v[4] = {}; };

  struct CMaterialInfo
  {
    std::string name;
    uint32_t shaderFile = 0;
    int64_t shader = 0;
    int32_t queue = 0;
    std::vector<std::string> keywords, disabled;
    std::vector<std::pair<std::string, std::string>> tags;
    std::vector<CMatTex> texs;
    std::vector<std::pair<std::string, int32_t>> ints;
    std::vector<std::pair<std::string, float>> floats;
    std::vector<CMatColor> colors;
  };

  inline bool ParseMaterialInfo(const uint8_t* obj, size_t size, bool big,
    bool newKeywords, bool hasInts, CMaterialInfo& m)
  {
    CData c(obj, size, big);
    auto count = [&]() -> uint32_t {
      const uint32_t n = c.U32();
      if (n > 4096) c.ok = false;
      return c.ok ? n : 0;
      };
    auto f = [&]() { const uint32_t u = c.U32(); float v; memcpy(&v, &u, 4); return v; };
    auto strings = [&](std::vector<std::string>& out) {
      const uint32_t n = count();
      for (uint32_t i = 0; i < n && c.ok; i++)
        out.push_back(c.Str());
      };

    m.name = c.Str();
    m.shaderFile = c.U32();
    m.shader = (int64_t)c.U64();
    if (newKeywords)
    {
      strings(m.keywords);
      std::vector<std::string> invalid;
      strings(invalid);
    }
    else
    {
      const std::string kw = c.Str();
      if (!kw.empty()) m.keywords.push_back(kw);
    }
    c.Take(4);                                      // lightmap flags
    c.Take(2);                                      // instancing, double sided GI
    c.Align();
    m.queue = (int32_t)c.U32();

    const uint32_t numTags = count();
    for (uint32_t i = 0; i < numTags && c.ok; i++)
    {
      const std::string a = c.Str();
      const std::string b = c.Str();
      m.tags.push_back(std::make_pair(a, b));
    }
    strings(m.disabled);

    const uint32_t numTex = count();
    for (uint32_t i = 0; i < numTex && c.ok; i++)
    {
      CMatTex t;
      t.slot = c.Str();
      t.file = c.U32();
      t.id = (int64_t)c.U64();
      for (float& v : t.v) v = f();                 // scale, offset
      m.texs.push_back(t);
    }
    if (hasInts)
    {
      const uint32_t n = count();
      for (uint32_t i = 0; i < n && c.ok; i++)
      {
        const std::string k = c.Str();
        const int32_t v = (int32_t)c.U32();
        m.ints.push_back(std::make_pair(k, v));
      }
    }
    const uint32_t numFloats = count();
    for (uint32_t i = 0; i < numFloats && c.ok; i++)
    {
      const std::string k = c.Str();
      const float v = f();
      m.floats.push_back(std::make_pair(k, v));
    }
    const uint32_t numColors = count();
    for (uint32_t i = 0; i < numColors && c.ok; i++)
    {
      CMatColor col;
      col.name = c.Str();
      for (float& v : col.v) v = f();
      m.colors.push_back(col);
    }
    return c.ok && size - c.pos <= 64;              
  }

  inline std::string DescribeShader(const uint8_t* p, size_t size, uint64_t fullSize,
    bool big, int64_t pathId, std::string& name)
  {
    CData c(p, size, big);
    name = c.Str();
    std::string text = "Shader: " + (name.empty() ? std::string("(unnamed)") : name) + "\n";
    text += "PathID: " + std::to_string(pathId) + "\n";
    text += "Size: " + std::to_string(fullSize) + " bytes\n";

    const uint32_t n = c.U32();
    if (!c.ok || n > 4096)
    {
      text += "Properties: could not be read\n";
      return text;
    }
    static const char* const kTypes[] = { "Color", "Vector", "Float", "Range", "Texture" };
    std::string list;
    uint32_t done = 0;
    while (done < n && c.ok)
    {
      const std::string pname = c.Str();
      const std::string desc = c.Str();
      const uint32_t attrs = c.U32();
      if (attrs > 256) c.ok = false;
      for (uint32_t i = 0; i < attrs && c.ok; i++)
        c.Str();
      const uint32_t type = c.U32();
      c.U32();                                      // flags
      c.Take(16);                                   // default value
      c.Str();                                      // default texture name
      c.U32();                                      // texture dimension
      if (!c.ok) break;
      list += "  " + pname + " (" + std::string(type < 5 ? kTypes[type] : "Unknown") + ")";
      if (!desc.empty()) list += " \"" + desc + "\"";
      list += "\n";
      done++;
    }
    text += "Properties: " + std::to_string(n);
    if (done < n) text += " (only " + std::to_string(done) + " could be read)";
    text += "\n" + list;
    return text;
  }

  template <class TRead, class TEntry>
  inline void DescribeAssets(const TRead& read, std::vector<TEntry>& entries, bool big, int major)
  {
    auto head = [&](const TEntry& e, size_t limit) {
      std::vector<uint8_t> data((size_t)(e.size < (uint64_t)limit ? e.size : (uint64_t)limit));
      if (!data.empty() && !read(e.offset, data.data(), data.size()))
        data.clear();
      return data;
      };
    auto stem = [](const TEntry& e) -> std::string {
      const size_t dot = e.path.find_last_of('.');
      return dot == std::string::npos ? e.path : e.path.substr(0, dot);
      };

    std::map<int64_t, size_t> byId;
    for (size_t i = 0; i < entries.size(); i++)
      if (entries[i].classId != 0 && !entries[i].isText)
        byId[entries[i].pathId] = i;

    std::vector<TEntry> extra;
    auto add = [&](const std::string& path, const std::string& text) {
      TEntry x;                                     // classId stays 0: never re-parsed
      x.path = path;
      x.text = text;
      x.isText = true;
      x.size = text.size();
      extra.push_back(x);
      };

    // Shaders
    std::map<int64_t, std::string> shaderNames;
    for (const TEntry& e : entries)
    {
      if (e.classId != 48) continue;
      const std::vector<uint8_t> data = head(e, 1 << 16);
      if (data.size() < 4) continue;
      std::string name;
      const std::string text = DescribeShader(data.data(), data.size(), e.size, big, e.pathId, name);
      shaderNames[e.pathId] = name;
      add("Shader/" + (name.empty() ? std::string("Shader") : SafeName(name))
        + "_" + std::to_string(e.pathId) + ".txt", text);
    }

    auto ref = [&](uint32_t file, int64_t id, int cls) -> std::string {
      if (file) return "external (file " + std::to_string(file) + ", id " + std::to_string(id) + ")";
      if (!id) return "none";
      const auto it = byId.find(id);
      if (it == byId.end() || entries[it->second].classId != cls)
        return "missing (id " + std::to_string(id) + ")";
      return stem(entries[it->second]);
      };

    for (const TEntry& e : entries)
    {
      if (e.classId != 21) continue;
      const std::vector<uint8_t> data = head(e, 1 << 20);
      if (data.size() < 16) continue;

      CMaterialInfo m;
      bool ok = false;
      for (int variant = 0; variant < 4 && !ok; variant++)
      {
        m = CMaterialInfo();
        ok = ParseMaterialInfo(data.data(), data.size(), big,
          (variant & 1) == 0, (variant & 2) == 0, m);
      }

      std::string text;
      if (!ok)
        text = "Material: could not be parsed (unrecognised layout)\nPathID: "
        + std::to_string(e.pathId) + "\n";
      else
      {
        text = "Material: " + m.name + "\n";
        text += "PathID: " + std::to_string(e.pathId) + "\n";
        std::string shader = ref(m.shaderFile, m.shader, 48);
        const auto sn = shaderNames.find(m.shader);
        if (!m.shaderFile && sn != shaderNames.end() && !sn->second.empty())
          shader += " \"" + sn->second + "\"";
        text += "Shader: " + shader + "\n";
        text += "RenderQueue: " + std::to_string(m.queue) + "\n";
        if (!m.keywords.empty())
        {
          text += "Keywords:";
          for (const std::string& k : m.keywords) text += " " + k;
          text += "\n";
        }
        if (!m.disabled.empty())
        {
          text += "DisabledPasses:";
          for (const std::string& k : m.disabled) text += " " + k;
          text += "\n";
        }
        for (const auto& t : m.tags)
          text += "Tag: " + t.first + " = " + t.second + "\n";

        text += "Textures: " + std::to_string(m.texs.size()) + "\n";
        for (const CMatTex& t : m.texs)
          text += "  " + t.slot + " -> " + ref(t.file, t.id, 28)
          + "  scale " + Fmt(t.v, 2) + "  offset " + Fmt(t.v + 2, 2) + "\n";
        text += "Floats: " + std::to_string(m.floats.size()) + "\n";
        for (const auto& v : m.floats)
          text += "  " + v.first + " = " + Fmt(&v.second, 1) + "\n";
        text += "Ints: " + std::to_string(m.ints.size()) + "\n";
        for (const auto& v : m.ints)
          text += "  " + v.first + " = " + std::to_string(v.second) + "\n";
        text += "Colors: " + std::to_string(m.colors.size()) + "\n";
        for (const CMatColor& v : m.colors)
          text += "  " + v.name + " = " + Fmt(v.v, 4) + "\n";
      }
      add(stem(e) + ".txt", text);
    }

    // MonoBehaviours
    auto goName = [&](int64_t id) -> std::string {
      const auto it = byId.find(id);
      if (it == byId.end() || entries[it->second].classId != 1) return std::string();
      const std::vector<uint8_t> data = head(entries[it->second], 1 << 16);
      CData d(data.data(), data.size(), big);
      d.Array(12);                                  // components
      d.Take(4);                                    // layer
      const std::string name = d.Str();
      return d.ok ? name : std::string();
      };

    typedef std::pair<std::string, std::string> CScript;   // class name, full description
    std::map<int64_t, CScript> scripts;
    auto script = [&](int64_t id) -> const CScript& {
      const auto cached = scripts.find(id);
      if (cached != scripts.end()) return cached->second;
      CScript r;
      const auto it = byId.find(id);
      if (major >= 5 && it != byId.end() && entries[it->second].classId == 115)
      {
        const std::vector<uint8_t> data = head(entries[it->second], 4096);
        CData c(data.data(), data.size(), big);
        c.Str();                                    // name
        c.U32();                                    // execution order
        c.Take(16);                                 // properties hash
        const std::string cls = c.Str();
        const std::string ns = c.Str();
        const std::string assembly = c.Str();
        if (c.ok)
        {
          r.first = cls;
          r.second = (ns.empty() ? std::string() : ns + ".") + cls
            + (assembly.empty() ? std::string() : " [" + assembly + "]");
        }
      }
      return scripts[id] = r;
      };

    for (const TEntry& e : entries)
    {
      if (e.classId != 114) continue;
      const std::vector<uint8_t> data = head(e, 4096);
      if (data.size() < 24) continue;
      CData c(data.data(), data.size(), big);
      const uint32_t goFile = c.U32();
      const int64_t goId = (int64_t)c.U64();
      const bool enabled = c.U8() != 0;
      c.Align();
      const uint32_t scriptFile = c.U32();
      const int64_t scriptId = (int64_t)c.U64();
      const std::string name = c.Str();
      if (!c.ok) continue;
      const uint64_t fields = e.size - c.pos;

      const std::string go = goFile ? std::string() : goName(goId);
      std::string scriptText, cls;
      if (scriptFile)
        scriptText = "external (file " + std::to_string(scriptFile) + ", id " + std::to_string(scriptId) + ")";
      else if (!scriptId)
        scriptText = "none";
      else
      {
        const CScript& s = script(scriptId);
        cls = s.first;
        scriptText = s.second.empty() ? "unresolved (MonoScript id " + std::to_string(scriptId) + ")" : s.second;
      }

      std::string text = "MonoBehaviour: " + (name.empty() ? (cls.empty() ? std::string("(unnamed)") : cls) : name) + "\n";
      text += "PathID: " + std::to_string(e.pathId) + "\n";
      text += "GameObject: " + (goFile ? "external (file " + std::to_string(goFile) + ")"
        : go.empty() ? (goId ? "id " + std::to_string(goId) : std::string("none")) : go) + "\n";
      text += std::string("Enabled: ") + (enabled ? "true" : "false") + "\n";
      text += "Script: " + scriptText + "\n";
      text += "FieldData: " + std::to_string(fields) + " bytes (values are not decoded, see the .dat)\n";

      const std::string base = (go.empty() ? std::string() : go + "_")
        + (name.empty() ? (cls.empty() ? std::string("MonoBehaviour") : cls) : name);
      add("MonoBehaviour/" + SafeName(base) + "_" + std::to_string(e.pathId) + ".txt", text);
    }

    entries.insert(entries.end(), extra.begin(), extra.end());
  }
}