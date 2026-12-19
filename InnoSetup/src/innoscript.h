#pragma once
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace InnoScript {

struct File { std::string dest; int32_t location; };

struct Result {
	bool ok = false;
	int32_t numLocations = 0;
	std::string script;
	std::vector<File> files;
	std::vector<std::pair<std::string, std::string>> extras;  // path, content
};

namespace detail {

inline uint64_t LE(const std::string& s, size_t off, int n)
{
	uint64_t v = 0;
	for (int i = 0; i < n && off + i < s.size(); i++)
		v |= (uint64_t)(uint8_t)s[off + i] << (8 * i);
	return v;
}

inline std::string Utf8(const std::string& w)
{
	std::string o;
	for (size_t i = 0; i + 1 < w.size(); i += 2)
	{
		uint32_t c = (uint32_t)LE(w, i, 2);
		if (c >= 0xD800 && c < 0xDC00 && i + 3 < w.size())
		{
			const uint32_t d = (uint32_t)LE(w, i + 2, 2);
			if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); i += 2; }
		}
		if (c < 0x80) o += (char)c;
		else if (c < 0x800) { o += (char)(0xC0 | (c >> 6)); o += (char)(0x80 | (c & 63)); }
		else if (c < 0x10000) { o += (char)(0xE0 | (c >> 12)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
		else { o += (char)(0xF0 | (c >> 18)); o += (char)(0x80 | ((c >> 12) & 63)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
	}
	return o;
}

struct Rec {
	std::vector<std::string> s, raw, a;
	std::string f;
};

struct Reader {
	const char* p;
	size_t size, pos = 0;
	bool ok = true;

	std::string Take(size_t n)
	{
		if (!ok || n > size - pos) { ok = false; return std::string(); }
		std::string r(p + pos, n);
		pos += n;
		return r;
	}
	std::string Blob()
	{
		const std::string len = Take(4);
		return Take((size_t)LE(len, 0, 4));
	}
	Rec Record(int wide, int ansi, size_t fixed)
	{
		Rec r;
		for (int i = 0; i < wide; i++) { r.raw.push_back(Blob()); r.s.push_back(Utf8(r.raw.back())); }
		for (int i = 0; i < ansi; i++) r.a.push_back(Blob());
		r.f = Take(fixed);
		r.f.resize(fixed);
		return r;
	}
	std::vector<Rec> Records(uint32_t count, int wide, int ansi, size_t fixed)
	{
		std::vector<Rec> v;
		for (uint32_t i = 0; i < count && ok; i++) v.push_back(Record(wide, ansi, fixed));
		return v;
	}
};

inline void Param(std::string& o, const char* name, const std::string& value, bool quote = true)
{
	if (value.empty()) return;
	o += name;
	o += ": ";
	if (!quote) { o += value; o += "; "; return; }
	o += '"';
	for (char c : value) { o += c; if (c == '"') o += '"'; }
	o += "\"; ";
}

inline void Const(std::string& o, const char* name, const std::string& value, bool always = false)
{
	if (always || !value.empty()) { o += name; o += "="; o += value; o += "\r\n"; }
}

inline void Flags(std::string& o, const std::string& flags)
{
	if (!flags.empty()) o += "Flags: " + flags;
	o += "\r\n";
}

template <size_t N>
inline std::string BitNames(uint64_t bits, const char* const (&names)[N])
{
	std::string r;
	for (size_t i = 0; i < N; i++)
		if (((bits >> i) & 1) && names[i][0]) { r += names[i]; r += ' '; }
	return r;
}

inline std::string VerStr(uint32_t v, uint16_t sp)
{
	const unsigned major = v >> 24, minor = (v >> 16) & 0xFF, build = v & 0xFFFF;
	char b[64];
	if (minor % 10 == 0) snprintf(b, sizeof(b), "%u.%u", major, minor / 10);
	else snprintf(b, sizeof(b), "%u.%02u", major, minor);
	std::string r = b;
	if (build) r += "." + std::to_string(build);
	if (sp) { r += " Service Pack " + std::to_string(sp >> 8); if (sp & 0xFF) r += "." + std::to_string(sp & 0xFF); }
	return r;
}

inline void Versions(std::string& o, const std::string& f, size_t off, const std::string& setupMin)
{
	if (f.compare(off, 10, setupMin) == 0) return;
	const uint32_t win = (uint32_t)LE(f, off, 4), nt = (uint32_t)LE(f, off + 4, 4);
	if (win > 0x04000000 || nt > 0x04000000)
		Param(o, "MinVersion", VerStr(win, 0) + "," + VerStr(nt, (uint16_t)LE(f, off + 8, 2)), false);
	const uint32_t bwin = (uint32_t)LE(f, off + 10, 4), bnt = (uint32_t)LE(f, off + 14, 4);
	if (bwin || bnt)
		Param(o, "OnlyBelowVersion", VerStr(bwin, 0) + "," + VerStr(bnt, (uint16_t)LE(f, off + 18, 2)), false);
}

inline const char* Pick(uint8_t v, std::initializer_list<const char*> names)
{
	return v < names.size() ? names.begin()[v] : "";
}

inline std::string RtfName(const std::string& base, const std::string& data)
{
	return base + (data.compare(0, 5, "{\\rtf") == 0 ? ".rtf" : ".txt");
}

inline std::string Backslashes(const std::string& s)
{
	std::string r = s;
	for (char& c : r) if (c == '/') c = '\\';
	return r;
}

}  // namespace detail

inline Result Build(const std::vector<char>& block, const std::string& version)
{
	using namespace detail;
	Result res;
	if (version.compare(0, 3, "7.1") != 0 || block.empty()) return res;

	Reader in{ block.data(), block.size() };

	const Rec h = in.Record(38, 4, 166);
	if (!in.ok) return res;

	uint32_t n[17];
	for (int i = 0; i < 17; i++) n[i] = (uint32_t)LE(h.f, i * 4, 4);
	enum { cLang, cMsg, cPerm, cType, cComp, cTask, cDir, cKey, cFile, cLoc, cIcon, cIni, cReg, cInsDel, cUnDel, cRun, cUnRun };

	const auto langs = in.Records(n[cLang], 4, 4, 19);
	const auto msgs = in.Records(n[cMsg], 2, 0, 4);
	in.Records(n[cPerm], 0, 1, 0);
	const auto types = in.Records(n[cType], 4, 0, 30);
	const auto comps = in.Records(n[cComp], 5, 0, 39);
	const auto tasks = in.Records(n[cTask], 6, 0, 23);
	const auto dirs = in.Records(n[cDir], 7, 0, 27);
	in.Records(n[cKey], 3, 0, 0);
	const auto files = in.Records(n[cFile], 15, 1, 81);
	const auto icons = in.Records(n[cIcon], 13, 0, 48);
	const auto inis = in.Records(n[cIni], 10, 0, 21);
	const auto regs = in.Records(n[cReg], 9, 0, 30);
	const auto insDel = in.Records(n[cInsDel], 7, 0, 21);
	const auto unDel = in.Records(n[cUnDel], 7, 0, 21);
	const auto runs = in.Records(n[cRun], 14, 0, 28);
	const auto unRuns = in.Records(n[cUnRun], 14, 0, 28);
	if (!in.ok) return res;

	std::string imageNames[2];
	const char* const imageBase[2] = { "WizardImage", "WizardSmallImage" };
	for (int list = 0; list < 2 && in.ok; list++)
	{
		const std::string c = in.Take(4);
		const uint32_t count = (uint32_t)LE(c, 0, 4);
		for (uint32_t i = 0; i < count && in.ok; i++)
		{
			const std::string data = in.Blob();
			const bool png = data.compare(0, 4, "\x89PNG") == 0;
			const std::string name = std::string("embedded/") + imageBase[list] + std::to_string(i) + (png ? ".png" : ".bmp");
			if (!imageNames[list].empty()) imageNames[list] += ",";
			imageNames[list] += Backslashes(name);
			res.extras.push_back({ name, data });
		}
	}

	const std::string setupMin = h.f.substr(72, 10);
	std::string o = "\xEF\xBB\xBF";
	o += "; Reconstructed from the compiled installer, not the original script\r\n";
	o += "; Inno Setup Version: " + version + " (Unicode)\r\n\r\n[Setup]\r\n";

	const uint8_t darkStyle = (uint8_t)h.f[100], privileges = (uint8_t)h.f[143], overrides = (uint8_t)h.f[144];
	const uint8_t langDialog = (uint8_t)h.f[145], compress = (uint8_t)h.f[147];
	const uint8_t dirPage = (uint8_t)h.f[148], groupPage = (uint8_t)h.f[149];
	const uint64_t extraSpace = LE(h.f, 129, 8), opt = LE(h.f, 158, 8);
	auto Has = [&](int bit) { return ((opt >> bit) & 1) != 0; };

	Const(o, "AppName", h.s[0], true);
	Const(o, "AppVerName", h.s[1]);
	Const(o, "AppId", h.s[2], true);
	Const(o, "AppVersion", h.s[9]);
	Const(o, "AppPublisher", h.s[4]);
	Const(o, "AppPublisherURL", h.s[5]);
	Const(o, "AppSupportPhone", h.s[6]);
	Const(o, "AppCopyright", h.s[3]);
	Const(o, "AppSupportURL", h.s[7]);
	Const(o, "AppUpdatesURL", h.s[8]);
	Const(o, "AppMutex", h.s[15]);
	Const(o, "AppComments", h.s[21]);
	Const(o, "AppModifyPath", h.s[22]);
	if (Has(1)) Const(o, "DefaultDirName", h.s[10]);
	else Const(o, "CreateAppDir", "no");
	if (h.s[11] != "(Default)") Const(o, "DefaultGroupName", h.s[11]);
	Const(o, "UninstallDisplayIcon", h.s[14]);
	Const(o, "UninstallDisplayName", h.s[13]);
	if (h.s[12] != "{app}") Const(o, "UninstallFilesDir", h.s[12]);
	Const(o, "Compression", Pick(compress, { "none", "zip", "bzip2", "lzma", "lzma2" }));
	Const(o, "ArchitecturesAllowed", h.s[29]);
	Const(o, "ArchitecturesInstallIn64BitMode", h.s[30]);
	if (h.s[24] != "yes") Const(o, "Uninstallable", h.s[24]);
	Const(o, "PrivilegesRequired", Pick(privileges, { "none", "poweruser", "", "lowest" }));
	Const(o, "PrivilegesRequiredOverridesAllowed", (overrides & 2) ? "dialog" : (overrides & 1) ? "commandline" : "");
	if (!Has(35)) Const(o, "UsePreviousPrivileges", "no");
	if (extraSpace) Const(o, "ExtraDiskSpaceRequired", std::to_string(extraSpace));
	Const(o, "DisableDirPage", Pick(dirPage, { "auto", "", "yes" }));
	Const(o, "DisableProgramGroupPage", Pick(groupPage, { "auto", "", "yes" }));
	Const(o, "ChangesEnvironment", h.s[27] == "no" ? "" : h.s[27]);
	Const(o, "ChangesAssociations", h.s[28]);
	Const(o, "ShowLanguageDialog", Pick(langDialog, { "yes", "no", "auto" }));
	if (Has(2)) Const(o, "AllowNoIcons", "yes");

	static const char* const kTextKey[3] = { "LicenseFile", "InfoBeforeFile", "InfoAfterFile" };
	static const char* const kTextName[3] = { "License", "InfoBefore", "InfoAfter" };
	for (int i = 0; i < 3; i++)
	{
		if (h.a[i].empty()) continue;
		const std::string name = RtfName(std::string("embedded/") + kTextName[i], h.a[i]);
		Const(o, kTextKey[i], Backslashes(name));
		res.extras.push_back({ name, h.a[i] });
	}
	if (!h.a[3].empty()) res.extras.push_back({ "embedded/CompiledCode.bin", h.a[3] });

	Const(o, "WizardStyle", std::string(Has(37) ? "modern" : "classic") + (darkStyle == 1 ? " dark" : darkStyle == 2 ? " dynamic" : " light"));
	Const(o, "WizardImageFile", imageNames[0]);
	Const(o, "WizardSmallImageFile", imageNames[1]);

	if (!files.empty()) o += "\r\n[Files]\r\n";
	for (const Rec& r : files)
	{
		static const char* const kOpt[] = {
			"confirmoverwrite", "uninsneveruninstall", "restartreplace", "deleteafterinstall",
			"regserver", "regtypelib", "sharedfile", "comparetimestamp", "fontisnttruetype",
			"skipifsourcedoesntexist", "overwritereadonly", "", "", "onlyifdestfileexists",
			"noregerror", "uninsrestartdelete", "onlyifdoesntexist", "ignoreversion", "promptifolder",
			"dontcopy", "uninsremovereadonly", "recursesubdirs", "replacesameversion",
			"dontverifychecksum", "uninsnosharedfileprompt", "createallsubdirs", "",
			"setntfscompression", "unsetntfscompression", "gacinstall", "download", "extractarchive" };
		if (r.f[80] != 0) continue;  
		const int32_t location = (int32_t)LE(r.f, 53, 4);
		const uint8_t bitness = (uint8_t)r.f[71];
		uint64_t bits = LE(r.f, 72, 8);
		if (bits & (1u << 3)) bits &= ~(uint64_t)2;  
		const std::string& dest = r.s[1];
		const size_t slash = dest.find_last_of('\\');
		const std::string dir = slash == std::string::npos ? std::string() : dest.substr(0, slash);

		if (location >= 0) res.files.push_back({ dest, location });
		else o += "; ";  
		Param(o, "Source", location >= 0 ? dest : r.s[0]);
		Param(o, "DestDir", dir.empty() ? dest : dir);
		Param(o, "FontInstall", r.s[2]);
		Param(o, "Components", r.s[4], false);
		Param(o, "Tasks", r.s[5], false);
		Param(o, "Languages", r.s[6]);
		Param(o, "Check", r.s[7]);
		Param(o, "BeforeInstall", r.s[9]);
		Param(o, "AfterInstall", r.s[8]);
		Versions(o, r.f, 33, setupMin);
		std::string fl = BitNames(bits, kOpt);
		if (bitness == 1) fl += "32bit "; else if (bitness == 2) fl += "64bit ";
		Flags(o, fl);
	}

	if (!dirs.empty()) o += "\r\n[Dirs]\r\n";
	for (const Rec& r : dirs)
	{
		static const char* const kOpt[] = { "uninsneveruninstall", "deleteafterinstall",
			"uninsalwaysuninstall", "setntfscompression", "unsetntfscompression" };
		Param(o, "Name", r.s[0]);
		Param(o, "Components", r.s[1], false);
		Param(o, "Tasks", r.s[2], false);
		Param(o, "Languages", r.s[3]);
		Param(o, "Check", r.s[4]);
		Versions(o, r.f, 4, setupMin);
		Flags(o, BitNames((uint8_t)r.f[26], kOpt));
	}

	if (!regs.empty()) o += "\r\n[Registry]\r\n";
	for (const Rec& r : regs)
	{
		static const char* const kOpt[] = { "createvalueifdoesntexist", "uninsdeletevalue", "uninsclearvalue",
			"uninsdeletekey", "uninsdeletekeyifempty", "preservestringtype", "deletekey", "deletevalue",
			"noerror", "dontcreatekey" };
		const uint32_t root = (uint32_t)LE(r.f, 20, 4);
		const uint8_t type = (uint8_t)r.f[26], bitness = (uint8_t)r.f[27];
		std::string rootName = root == 0x80000000u ? "HKCR" : root == 0x80000001u ? "HKCU" :
			root == 0x80000002u ? "HKLM" : root == 0x80000003u ? "HKU" : root == 0x80000005u ? "HKCC" : root == 1 ? "HKA" : "";
		if (!rootName.empty()) rootName += bitness == 1 ? "32" : bitness == 2 ? "64" : "";
		std::string data = r.s[2];
		if (type == 4)  
		{
			data.clear();
			for (size_t i = 0; i < r.raw[2].size(); i += 2)
			{
				char b[4];
				snprintf(b, sizeof(b), "%02X", (uint8_t)r.raw[2][i]);
				if (i) data += ' ';
				data += b;
			}
		}
		else if (type == 5)
		{
			std::string m;
			for (char c : data) if (c) m += c; else m += "{break}";
			data = m;
		}
		Param(o, "Root", rootName, false);
		Param(o, "Subkey", r.s[0]);
		Param(o, "ValueName", r.s[1]);
		Param(o, "ValueType", Pick(type, { "", "String", "ExpandSZ", "Dword", "Binary", "MultiSZ", "Qword" }), false);
		Param(o, "ValueData", data);
		Param(o, "Components", r.s[3], false);
		Param(o, "Tasks", r.s[4], false);
		Param(o, "Languages", r.s[5]);
		Param(o, "Check", r.s[6]);
		Param(o, "BeforeInstall", r.s[8]);
		Param(o, "AfterInstall", r.s[7]);
		Versions(o, r.f, 0, setupMin);
		Flags(o, BitNames(LE(r.f, 28, 2), kOpt));
	}

	if (!inis.empty()) o += "\r\n[INI]\r\n";
	for (const Rec& r : inis)
	{
		static const char* const kOpt[] = { "createkeyifdoesntexist", "uninsdeleteentry",
			"uninsdeletesection", "uninsdeletesectionifempty" };
		Param(o, "FileName", r.s[0]);
		Param(o, "Section", r.s[1]);
		Param(o, "Key", r.s[2]);
		Param(o, "String", r.s[3]);
		Param(o, "Components", r.s[4], false);
		Param(o, "Tasks", r.s[5], false);
		Param(o, "Languages", r.s[6]);
		Param(o, "Check", r.s[7]);
		Versions(o, r.f, 0, setupMin);
		Flags(o, BitNames((uint8_t)r.f[20], kOpt));
	}

	auto PrintRuns = [&](const char* section, const std::vector<Rec>& list)
	{
		static const char* const kOpt[] = { "shellexec", "skipifdoesntexist", "postinstall", "unchecked",
			"skipifsilent", "skipifnotsilent", "hidewizard", "runasoriginaluser", "dontlogparameters", "logoutput" };
		if (!list.empty()) o += std::string("\r\n[") + section + "]\r\n";
		for (const Rec& r : list)
		{
			const uint8_t wait = (uint8_t)r.f[24], bitness = (uint8_t)r.f[25];
			Param(o, "Filename", r.s[0]);
			Param(o, "Parameters", r.s[1]);
			Param(o, "WorkingDir", r.s[2]);
			Param(o, "RunOnceId", r.s[3]);
			Param(o, "StatusMsg", r.s[4]);
			Param(o, "Verb", r.s[5]);
			Param(o, "Description", r.s[6]);
			Param(o, "Components", r.s[7], false);
			Param(o, "Tasks", r.s[8], false);
			Param(o, "Languages", r.s[9]);
			Param(o, "Check", r.s[10]);
			Param(o, "BeforeInstall", r.s[12]);
			Param(o, "AfterInstall", r.s[11]);
			Versions(o, r.f, 0, setupMin);
			std::string fl = BitNames(LE(r.f, 26, 2), kOpt);
			if (bitness == 1) fl += "32bit "; else if (bitness == 2) fl += "64bit ";
			fl += wait == 1 ? "nowait" : wait == 2 ? "waituntilidle" : "waituntilterminated";
			Flags(o, fl);
		}
	};
	PrintRuns("Run", runs);
	PrintRuns("UninstallRun", unRuns);

	if (!icons.empty()) o += "\r\n[Icons]\r\n";
	for (const Rec& r : icons)
	{
		static const char* const kOpt[] = { "uninsneveruninstall", "createonlyiffileexists", "useapppaths",
			"excludefromshowinnewinstall", "preventpinning" };
		const int32_t iconIndex = (int32_t)LE(r.f, 36, 4), show = (int32_t)LE(r.f, 40, 4);
		const uint8_t close = (uint8_t)r.f[44];
		Param(o, "Name", r.s[0]);
		Param(o, "Filename", r.s[1]);
		Param(o, "Parameters", r.s[2]);
		Param(o, "WorkingDir", r.s[3]);
		Param(o, "IconFilename", r.s[4]);
		if (iconIndex) Param(o, "IconIndex", std::to_string(iconIndex), false);
		Param(o, "Comment", r.s[5]);
		Param(o, "Components", r.s[6], false);
		Param(o, "Tasks", r.s[7], false);
		Param(o, "Languages", r.s[8]);
		Param(o, "Check", r.s[9]);
		Param(o, "BeforeInstall", r.s[11]);
		Param(o, "AfterInstall", r.s[10]);
		Param(o, "AppUserModelID", r.s[12]);
		Versions(o, r.f, 16, setupMin);
		std::string fl = close == 1 ? "closeonexit " : close == 2 ? "dontcloseonexit " : "";
		if (show == 3) fl += "runmaximized "; else if (show == 7) fl += "runminimized ";
		Flags(o, fl + BitNames((uint8_t)r.f[47], kOpt));
	}

	if (!tasks.empty()) o += "\r\n[Tasks]\r\n";
	for (const Rec& r : tasks)
	{
		static const char* const kOpt[] = { "exclusive", "unchecked", "restart", "checkedonce", "dontinheritcheck" };
		Param(o, "Name", r.s[0]);
		Param(o, "Description", r.s[1]);
		Param(o, "GroupDescription", r.s[2]);
		Param(o, "Components", r.s[3]);
		Param(o, "Languages", r.s[4]);
		Param(o, "Check", r.s[5]);
		Versions(o, r.f, 2, setupMin);
		Flags(o, BitNames((uint8_t)r.f[22], kOpt));
	}

	if (!comps.empty()) o += "\r\n[Components]\r\n";
	for (const Rec& r : comps)
	{
		static const char* const kOpt[] = { "fixed", "restart", "disablenouninstallwarning", "exclusive", "dontinheritcheck" };
		std::string typeList = r.s[2];
		for (char& c : typeList) if (c == ',') c = ' ';
		const uint64_t space = LE(r.f, 0, 8);
		Param(o, "Name", r.s[0]);
		Param(o, "Description", r.s[1]);
		Param(o, "Types", typeList);
		if (space) Param(o, "ExtraDiskSpaceRequired", std::to_string(space));
		Param(o, "Languages", r.s[3]);
		Versions(o, r.f, 10, setupMin);
		Flags(o, BitNames((uint8_t)r.f[30], kOpt));
	}

	auto PrintDeletes = [&](const char* section, const std::vector<Rec>& list)
	{
		if (!list.empty()) o += std::string("\r\n[") + section + "]\r\n";
		for (const Rec& r : list)
		{
			Param(o, "Type", Pick((uint8_t)r.f[20], { "files", "filesandordirs", "dirifempty" }), false);
			Param(o, "Name", r.s[0]);
			Param(o, "Components", r.s[1], false);
			Param(o, "Tasks", r.s[2], false);
			Param(o, "Languages", r.s[3]);
			Param(o, "Check", r.s[4], false);
			Versions(o, r.f, 0, setupMin);
			o += "\r\n";
		}
	};
	PrintDeletes("InstallDelete", insDel);
	PrintDeletes("UninstallDelete", unDel);

	if (!types.empty()) o += "\r\n[Types]\r\n";
	for (const Rec& r : types)
	{
		Param(o, "Name", r.s[0]);
		Param(o, "Description", r.s[1]);
		Param(o, "Languages", r.s[2]);
		Versions(o, r.f, 0, setupMin);
		Flags(o, (r.f[20] & 1) ? "iscustom" : "");
	}

	if (!msgs.empty()) o += "\r\n[CustomMessages]\r\n";
	for (const Rec& r : msgs)
	{
		const int32_t lang = (int32_t)LE(r.f, 0, 4);
		std::string name = r.s[0], value;
		if (lang >= 0 && (size_t)lang < langs.size()) name = langs[lang].s[0] + "." + name;
		for (size_t i = 0; i < r.s[1].size(); i++)
		{
			const char c = r.s[1][i];
			if (c == '\r') continue;
			if (c == '\n') value += "%n"; else value += c;
		}
		o += name + "=" + value + "\r\n";
	}

	if (!langs.empty()) o += "\r\n[Languages]\r\n; The .isl files are stubs: use the real language files to recompile\r\n";
	for (const Rec& r : langs)
	{
		const std::string base = "embedded/" + r.s[0];
		Param(o, "Name", r.s[0]);
		Param(o, "MessagesFile", Backslashes(base + ".isl"));
		for (int i = 0; i < 3; i++) 
		{
			if (r.a[i + 1].empty()) continue;
			const std::string name = RtfName(base + kTextName[i], r.a[i + 1]);
			Param(o, kTextKey[i], Backslashes(name));
			res.extras.push_back({ name, r.a[i + 1] });
		}
		o += "\r\n";

		char id[8];
		snprintf(id, sizeof(id), "$%04X", (unsigned)LE(r.f, 0, 2));
		std::string isl = "\xEF\xBB\xBF[LangOptions]\r\n";
		Const(isl, "LanguageName", r.s[1]);
		Const(isl, "LanguageID", id);
		Const(isl, "DialogFontName", r.s[2]);
		Const(isl, "WelcomeFontName", r.s[3]);
		Const(isl, "DialogFontSize", std::to_string((int32_t)LE(r.f, 2, 4)));
		Const(isl, "WelcomeFontSize", std::to_string((int32_t)LE(r.f, 14, 4)));
		if (r.f[18]) Const(isl, "RightToLeft", "yes");
		res.extras.push_back({ base + ".isl", isl });
	}

	res.numLocations = (int32_t)n[cLoc];
	res.script = std::move(o);
	res.ok = true;
	return res;
}

}  // namespace InnoScript
