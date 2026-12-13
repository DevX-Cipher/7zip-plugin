#pragma once
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <fstream>
#include <string>
#include <cstdarg>
#include <cstdlib>
#include <cwchar>

// Flip to 1 to log in Release builds too.
#ifndef NXFW_FORCE_LOG
#define NXFW_FORCE_LOG 0
#endif

#if defined(_DEBUG) || NXFW_FORCE_LOG

#define NXFW_LOG_FILE L"switch.log"

// --- Internal logging helper: every level goes to one file ---
inline void _writeLog(const wchar_t* level, const wchar_t* format, va_list args) {
  wchar_t* userProfile = nullptr;
  size_t len = 0;
  errno_t err = _wdupenv_s(&userProfile, &len, L"USERPROFILE");
  if (err != 0 || !userProfile) return;

  std::wstring logFilePath = std::wstring(userProfile) + L"\\Desktop\\" + NXFW_LOG_FILE;
  free(userProfile); // _wdupenv_s allocates memory

  wchar_t buffer[2048];
  _vsnwprintf_s(buffer, _countof(buffer), _TRUNCATE, format, args);

  SYSTEMTIME t;
  GetLocalTime(&t);
  wchar_t stamp[32];
  swprintf(stamp, _countof(stamp), L"%02u:%02u:%02u.%03u",
    t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);

  std::wofstream logFile(logFilePath, std::ios::app);
  if (logFile.is_open()) {
    logFile << stamp << L" [" << level << L"] " << buffer << std::endl;
  }
}

// --- LogDebug / LogInfo / LogError ---
inline void logDebug(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"DEBUG", format, args);
  va_end(args);
}

inline void logInfo(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"INFO ", format, args);
  va_end(args);
}

inline void logError(const wchar_t* format, ...) {
  va_list args;
  va_start(args, format);
  _writeLog(L"ERROR", format, args);
  va_end(args);
}

// --- Overloads for std::string/std::wstring ---
inline void logDebug(const std::wstring& msg) { logDebug(L"%s", msg.c_str()); }
inline void logDebug(const std::string& msg) { logDebug(L"%S", msg.c_str()); }

inline void logInfo(const std::wstring& msg) { logInfo(L"%s", msg.c_str()); }
inline void logInfo(const std::string& msg) { logInfo(L"%S", msg.c_str()); }

inline void logError(const std::wstring& msg) { logError(L"%s", msg.c_str()); }
inline void logError(const std::string& msg) { logError(L"%S", msg.c_str()); }

#else

// --- No-op in release builds ---
inline void logDebug(const wchar_t*, ...) {}
inline void logInfo(const wchar_t*, ...) {}
inline void logError(const wchar_t*, ...) {}

inline void logDebug(const std::wstring&) {}
inline void logInfo(const std::wstring&) {}
inline void logError(const std::wstring&) {}

inline void logDebug(const std::string&) {}
inline void logInfo(const std::string&) {}
inline void logError(const std::string&) {}

#endif