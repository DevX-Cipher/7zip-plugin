#pragma once
#define _CRT_SECURE_NO_WARNINGS

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <fstream>
#include <string>

#ifdef _DEBUG

// --- Internal helper: build the log file path on the Desktop ---
inline std::wstring _logPath(const std::wstring& fileName) {
  wchar_t* userProfile = nullptr;
  size_t len = 0;
  errno_t err = _wdupenv_s(&userProfile, &len, L"USERPROFILE");
  if (err != 0 || !userProfile) return std::wstring();

  std::wstring path = std::wstring(userProfile) + L"\\Desktop\\" + fileName;
  free(userProfile); // _wdupenv_s allocates memory
  return path;
}

// --- Internal logging helper (wide) ---
inline void _writeLog(const std::wstring& fileName, const wchar_t* level, const wchar_t* format, va_list args) {
  const std::wstring path = _logPath(fileName);
  if (path.empty()) return;

  wchar_t buffer[1024] = {};
  vswprintf(buffer, sizeof(buffer) / sizeof(buffer[0]), format, args);

  std::wofstream logFile(path, std::ios::app);
  if (logFile.is_open()) {
    logFile << L"[" << level << L"] " << buffer << std::endl;
  }
}

// --- Internal logging helper (narrow) ---
inline void _writeLog(const std::wstring& fileName, const char* level, const char* format, va_list args) {
  va_list copy;
  va_copy(copy, args);
  const int needed = vsnprintf(nullptr, 0, format, copy); // measure first
  va_end(copy);
  if (needed < 0) return;

  std::string msg(static_cast<size_t>(needed) + 1, '\0');
  vsnprintf(&msg[0], msg.size(), format, args);
  msg.resize(static_cast<size_t>(needed));

  // std::endl adds a newline, so drop any trailing one from the message
  while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r'))
    msg.pop_back();

  const std::wstring path = _logPath(fileName);
  if (path.empty()) return;

  std::ofstream logFile(path, std::ios::app);
  if (logFile.is_open()) {
    logFile << "[" << level << "] " << msg << std::endl;
  }
}

// --- LogDebug ---
inline void logDebug(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"Innosetup.log", L"DEBUG", format, args);
  va_end(args);
}

inline void logDebug(const char* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"Innosetup.log", "DEBUG", format, args);
  va_end(args);
}

// --- Overloads for std::string/std::wstring ---
inline void logDebug(const std::wstring& msg) { logDebug(L"%s", msg.c_str()); }
inline void logDebug(const std::string& msg) { logDebug("%s", msg.c_str()); }

#else

// --- No-op in release builds ---
inline void logDebug(const wchar_t*, ...) {}
inline void logInfo(const wchar_t*, ...) {}
inline void logError(const wchar_t*, ...) {}

inline void logDebug(const char*, ...) {}
inline void logInfo(const char*, ...) {}
inline void logError(const char*, ...) {}

inline void logDebug(const std::wstring&) {}
inline void logInfo(const std::wstring&) {}
inline void logError(const std::wstring&) {}

inline void logDebug(const std::string&) {}
inline void logInfo(const std::string&) {}
inline void logError(const std::string&) {}

#endif