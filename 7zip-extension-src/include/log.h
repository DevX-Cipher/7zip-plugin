#pragma once
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <string>
#ifdef _DEBUG
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fstream>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>

EXTERN_C IMAGE_DOS_HEADER __ImageBase;

inline std::wstring _logName() {
  wchar_t path[MAX_PATH] = {};
  DWORD len = GetModuleFileNameW(reinterpret_cast<HMODULE>(&__ImageBase), path, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) return L"plugin";

  std::wstring name(path, len);
  size_t slash = name.find_last_of(L"\\/");
  if (slash != std::wstring::npos) name.erase(0, slash + 1);
  size_t dot = name.find_last_of(L'.');
  if (dot != std::wstring::npos) name.erase(dot);

  if (name.size() > 3 && _wcsicmp(name.c_str() + name.size() - 3, L"x64") == 0) {
    name.erase(name.size() - 3);
    if (name.size() > 1 && name.back() == L'_') name.pop_back();
  }
  return name;
}

inline std::string _toUtf8(const wchar_t* text) {
  int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
  if (size <= 1) return std::string();
  std::string out(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, -1, &out[0], size, nullptr, nullptr);
  out.resize(size - 1); 
  return out;
}

inline void _writeLine(const wchar_t* suffix, const char* level, std::string text) {
  wchar_t* userProfile = nullptr;
  size_t len = 0;
  if (_wdupenv_s(&userProfile, &len, L"USERPROFILE") != 0 || !userProfile) return;

  std::wstring logFilePath = std::wstring(userProfile) + L"\\Desktop\\" + _logName() + suffix;
  free(userProfile);

  while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();

  std::ofstream logFile(logFilePath.c_str(), std::ios::app);
  if (logFile.is_open()) {
    logFile << "[" << level << "] " << text << std::endl;
  }
}

inline void _writeLog(const wchar_t* suffix, const char* level, const wchar_t* format, va_list args) {
  wchar_t buffer[4096];
  _vsnwprintf_s(buffer, _countof(buffer), _TRUNCATE, format, args);
  _writeLine(suffix, level, _toUtf8(buffer));
}

inline void _writeLog(const wchar_t* suffix, const char* level, const char* format, va_list args) {
  char buffer[4096];
  _vsnprintf_s(buffer, sizeof(buffer), _TRUNCATE, format, args);
  _writeLine(suffix, level, buffer);
}

inline void logDebug(const char* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_debug.log", "DEBUG", format, args);
  va_end(args);
}

inline void logDebug(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_debug.log", "DEBUG", format, args);
  va_end(args);
}

inline void logInfo(const char* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_info.log", "INFO", format, args);
  va_end(args);
}

inline void logInfo(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_info.log", "INFO", format, args);
  va_end(args);
}

inline void logError(const char* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_error.log", "ERROR", format, args);
  va_end(args);
}

inline void logError(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"_error.log", "ERROR", format, args);
  va_end(args);
}

inline void logDebug(const std::wstring& msg) { logDebug(L"%ls", msg.c_str()); }
inline void logDebug(const std::string& msg) { logDebug("%s", msg.c_str()); }

inline void logInfo(const std::wstring& msg) { logInfo(L"%ls", msg.c_str()); }
inline void logInfo(const std::string& msg) { logInfo("%s", msg.c_str()); }

inline void logError(const std::wstring& msg) { logError(L"%ls", msg.c_str()); }
inline void logError(const std::string& msg) { logError("%s", msg.c_str()); }

#else

inline void logDebug(const char*, ...) {}
inline void logDebug(const wchar_t*, ...) {}
inline void logInfo(const char*, ...) {}
inline void logInfo(const wchar_t*, ...) {}
inline void logError(const char*, ...) {}
inline void logError(const wchar_t*, ...) {}

inline void logDebug(const std::wstring&) {}
inline void logInfo(const std::wstring&) {}
inline void logError(const std::wstring&) {}

inline void logDebug(const std::string&) {}
inline void logInfo(const std::string&) {}
inline void logError(const std::string&) {}

#endif