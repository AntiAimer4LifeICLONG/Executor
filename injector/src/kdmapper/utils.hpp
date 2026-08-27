#pragma once

#include <Windows.h>
#include <string>
#include <vector>
#include <iostream>

#if defined(DISABLE_OUTPUT)
#define vLog(content)
#else
#define vLog(content) std::wcout << content
#endif

namespace vutil
{
    std::wstring TmpPath();
    bool FileRead(const std::wstring& path, std::vector<BYTE>* buf);
    bool FileWrite(const std::wstring& path, const char* addr, size_t sz);
    uint64_t KModAddr(const std::string& mod_name);
    BOOLEAN MatchBytes(const BYTE* data, const BYTE* mask, const char* pat);
    uintptr_t ScanPat(uintptr_t base, uintptr_t len, BYTE* mask, const char* pat);
    PVOID ScanSec(const char* name, uintptr_t mod, PULONG size);
    std::wstring AppDir();
}
