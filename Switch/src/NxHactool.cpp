// hactool linked into the plugin, run in a child process via rundll32.
// hactool calls exit() on errors, which must never happen inside 7-Zip itself.
#include <windows.h>
#include <shellapi.h>
#include <fcntl.h>
#include <io.h>
#include <locale.h>
#include <stdio.h>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "shell32.lib")
#endif

extern "C" int __cdecl hactool_main(int argc, char** argv);

// rundll32 does not set up stdout/stderr, so attach them to the parent's pipe.
static void Redirect(DWORD id, FILE* stream)
{
	HANDLE h = nullptr;
	if (!DuplicateHandle(GetCurrentProcess(), GetStdHandle(id), GetCurrentProcess(),
		&h, 0, FALSE, DUPLICATE_SAME_ACCESS)) return;
	int fd = _open_osfhandle((intptr_t)h, _O_TEXT);
	FILE* f = nullptr;
#ifdef _MSC_VER
	freopen_s(&f, "NUL", "w", stream);
#else
	f = freopen("NUL", "w", stream);
#endif
	if (f && fd >= 0) _dup2(fd, _fileno(stream));
}

extern "C" void CALLBACK NxHactoolW(HWND, HINSTANCE, LPWSTR cmdLine, int)
{
#ifdef _MSC_VER
#pragma comment(linker, "/EXPORT:NxHactoolW=" __FUNCDNAME__)
#endif
	Redirect(STD_OUTPUT_HANDLE, stdout);
	Redirect(STD_ERROR_HANDLE, stderr);
	setlocale(LC_ALL, ".UTF8"); // so fopen() accepts non-ASCII paths

	int argc = 0;
	std::wstring line = std::wstring(L"hactool ") + cmdLine;
	wchar_t** wide = CommandLineToArgvW(line.c_str(), &argc);
	if (!wide) return;

	std::vector<std::string> args;
	for (int i = 0; i < argc; i++)
	{
		int n = WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, nullptr, 0, nullptr, nullptr);
		std::string s(n, 0);
		WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, &s[0], n, nullptr, nullptr);
		args.push_back(s.c_str());
	}
	LocalFree(wide);

	std::vector<char*> argv;
	for (auto& a : args) argv.push_back(&a[0]);
	argv.push_back(nullptr);
	hactool_main(argc, argv.data());
	fflush(stdout);
	fflush(stderr);
}
