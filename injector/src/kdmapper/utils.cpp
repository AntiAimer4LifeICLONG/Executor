#include "utils.hpp"
#include <Windows.h>
#include <iostream>
#include <vector>
#include <fstream>

#include "nt.hpp"

std::wstring vutil::TmpPath() {
    wchar_t buf[MAX_PATH + 1] = { 0 };
    const uint32_t r = GetTempPathW(sizeof(buf) / 2, buf);
    if (!r || r > MAX_PATH + 1) {
        vLog(L"[-] GetTempPath failed" << std::endl);
        return L"";
    }
    if (buf[wcslen(buf) - 1] == L'\\')
        buf[wcslen(buf) - 1] = 0x0;
    return std::wstring(buf);
}

bool vutil::FileRead(const std::wstring& path, std::vector<BYTE>* buf) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return false;
    buf->assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    f.close();
    return true;
}

bool vutil::FileWrite(const std::wstring& path, const char* addr, size_t sz) {
    std::ofstream f(path.c_str(), std::ios_base::out | std::ios_base::binary);
    if (!f.write(addr, sz)) {
        f.close();
        return false;
    }
    f.close();
    return true;
}

uint64_t vutil::KModAddr(const std::string& mod_name) {
    void* buf = nullptr;
    DWORD buf_sz = 0;

    NTSTATUS st = NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(nt::SystemModuleInformation), buf, buf_sz, &buf_sz);

    while (st == STATUS_INFO_LENGTH_MISMATCH) {
        if (buf != nullptr)
            VirtualFree(buf, 0, MEM_RELEASE);
        buf = VirtualAlloc(nullptr, buf_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        st = NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(nt::SystemModuleInformation), buf, buf_sz, &buf_sz);
    }

    if (!NT_SUCCESS(st)) {
        if (buf != nullptr)
            VirtualFree(buf, 0, MEM_RELEASE);
        return 0;
    }

    const auto mods = static_cast<nt::PRTL_PROCESS_MODULES>(buf);
    if (!mods)
        return 0;

    for (auto i = 0u; i < mods->NumberOfModules; ++i) {
        const std::string cur = std::string(reinterpret_cast<char*>(mods->Modules[i].FullPathName) + mods->Modules[i].OffsetToFileName);
        if (!_stricmp(cur.c_str(), mod_name.c_str())) {
            const uint64_t res = reinterpret_cast<uint64_t>(mods->Modules[i].ImageBase);
            VirtualFree(buf, 0, MEM_RELEASE);
            return res;
        }
    }

    VirtualFree(buf, 0, MEM_RELEASE);
    return 0;
}

BOOLEAN vutil::MatchBytes(const BYTE* data, const BYTE* mask, const char* pat) {
    for (; *pat; ++pat, ++data, ++mask)
        if (*pat == 'x' && *data != *mask)
            return 0;
    return (*pat) == 0;
}

uintptr_t vutil::ScanPat(uintptr_t base, uintptr_t len, BYTE* mask, const char* pat) {
    size_t max = len - strlen(pat);
    for (uintptr_t i = 0; i < max; i++)
        if (MatchBytes((BYTE*)(base + i), mask, pat))
            return (uintptr_t)(base + i);
    return 0;
}

PVOID vutil::ScanSec(const char* name, uintptr_t mod, PULONG size) {
    size_t nl = strlen(name);
    PIMAGE_NT_HEADERS hdr = (PIMAGE_NT_HEADERS)(mod + ((PIMAGE_DOS_HEADER)mod)->e_lfanew);
    PIMAGE_SECTION_HEADER secs = IMAGE_FIRST_SECTION(hdr);
    for (DWORD i = 0; i < hdr->FileHeader.NumberOfSections; ++i) {
        PIMAGE_SECTION_HEADER sec = &secs[i];
        if (memcmp(sec->Name, name, nl) == 0 && nl == strlen((char*)sec->Name)) {
            if (!sec->VirtualAddress)
                return 0;
            if (size)
                *size = sec->Misc.VirtualSize;
            return (PVOID)(mod + sec->VirtualAddress);
        }
    }
    return 0;
}

std::wstring vutil::AppDir() {
    wchar_t buf[1024];
    GetModuleFileNameW(NULL, buf, 1024);
    std::wstring::size_type pos = std::wstring(buf).find_last_of(L"\\/");
    return std::wstring(buf).substr(0, pos);
}
