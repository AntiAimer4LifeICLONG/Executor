#pragma once
#include <vector>
#include <Windows.h>
#include <TlHelp32.h>
#include "../../../shared/ioctls.h"

extern HANDLE g_Drv;
extern DWORD  g_Pid;

HANDLE g_Proc = NULL;
DWORD  g_Old  = 0;

template<typename T>
T Read(uintptr_t adr) {
    T val{};
    READ_MEMORY_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)adr;
    req.Buffer     = &val;
    req.Size       = sizeof(T);
    DWORD br;
    DeviceIoControl(g_Drv, IOCTL_READ_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
    return val;
}

bool Read(uintptr_t adr, void* buf, size_t sz) {
    READ_MEMORY_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)adr;
    req.Buffer     = buf;
    req.Size       = sz;
    DWORD br;
    return DeviceIoControl(g_Drv, IOCTL_READ_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
}

template<typename T>
bool Write(uintptr_t adr, const T& val) {
    WRITE_MEMORY_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)adr;
    req.Buffer     = (PVOID)&val;
    req.Size       = sizeof(T);
    DWORD br;
    return DeviceIoControl(g_Drv, IOCTL_WRITE_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
}

bool Write(uintptr_t adr, const void* buf, size_t sz) {
    constexpr size_t kChunk = 0x1000;
    for (size_t off = 0; off < sz; off += kChunk) {
        size_t chunk = (sz - off < kChunk) ? (sz - off) : kChunk;
        WRITE_MEMORY_REQ req{};
        req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
        req.RemoteBase = (PVOID)(adr + off);
        req.Buffer     = (PVOID)((const uint8_t*)buf + off);
        req.Size       = chunk;
        DWORD br;
        if (!DeviceIoControl(g_Drv, IOCTL_WRITE_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr))
            return false;
    }
    return true;
}

bool Prot(uintptr_t adr, SIZE_T sz, DWORD nPr) {
    PROTECT_MEMORY_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)adr;
    req.Size       = sz;
    req.NewProtect = nPr;
    DWORD br;
    bool ok = DeviceIoControl(g_Drv, IOCTL_PROTECT_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
    if (ok) g_Old = req.OldProtect;
    return ok;
}

uintptr_t Alloc(SIZE_T sz, DWORD nPr) {
    ALLOCATE_MEMORY_REQ req{};
    req.TargetPid = (HANDLE)(ULONG_PTR)g_Pid;
    req.Size      = sz;
    req.Protect   = nPr;
    DWORD br;
    if (DeviceIoControl(g_Drv, IOCTL_ALLOCATE_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr))
        return (uintptr_t)req.RemoteBase;
    return 0;
}

bool Free(uintptr_t adr, SIZE_T sz = 0) {
    FREE_MEMORY_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)adr;
    req.Size       = sz;
    DWORD br;
    return DeviceIoControl(g_Drv, IOCTL_FREE_MEMORY, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
}

uintptr_t GetPeb() {
    GET_PEB_REQ req{};
    req.TargetPid = (HANDLE)(ULONG_PTR)g_Pid;
    DWORD br;
    if (!DeviceIoControl(g_Drv, IOCTL_GET_PEB, &req, sizeof(req), &req, sizeof(req), &br, nullptr))
        return 0;
    return (uintptr_t)req.PebAddress;
}

bool InvokeApc(DWORD tid, uintptr_t routine, uintptr_t arg) {
    INVOKE_REMOTE_REQ req{};
    req.TargetPid    = (HANDLE)(ULONG_PTR)g_Pid;
    req.TargetTid    = (HANDLE)(ULONG_PTR)tid;
    req.StartRoutine = (PVOID)routine;
    req.Argument     = (PVOID)arg;
    DWORD br;
    return DeviceIoControl(g_Drv, IOCTL_INVOKE_REMOTE, &req, sizeof(req), &req, sizeof(req), &br, nullptr) != 0;
}

std::vector<DWORD> EnumTids(DWORD pid) {
    std::vector<DWORD> tids;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (s == INVALID_HANDLE_VALUE) return tids;
    THREADENTRY32 te{ sizeof(te) };
    for (BOOL ok = Thread32First(s, &te); ok; ok = Thread32Next(s, &te))
        if (te.th32OwnerProcessID == pid) tids.push_back(te.th32ThreadID);
    CloseHandle(s);
    return tids;
}

bool IsCfgValid(uintptr_t dllBase, uintptr_t targetVA) {
    DWORD rva = (DWORD)(targetVA - dllBase);
    auto dos = Read<IMAGE_DOS_HEADER>(dllBase);
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto nt = Read<IMAGE_NT_HEADERS>(dllBase + dos.e_lfanew);
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    auto& lcDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!lcDir.VirtualAddress || lcDir.Size < 0x94) return true;
    uint8_t buf[0x94]{};
    if (!Read(dllBase + lcDir.VirtualAddress, buf, sizeof(buf))) return true;
    uint32_t flags = *(uint32_t*)(buf + 0x90);
    if (!(flags & 0x400)) return true;
    uint64_t table = *(uint64_t*)(buf + 0x80);
    uint64_t count = *(uint64_t*)(buf + 0x88);
    if (!table || !count || count > 0x80000) return true;
    DWORD stride = 4 + ((flags >> 28) & 0xF);
    std::vector<uint8_t> gfids((size_t)(count * stride));
    if (!Read(table, gfids.data(), gfids.size())) return false;
    for (uint64_t i = 0; i < count; i++) {
        if (*(DWORD*)(gfids.data() + i * stride) != rva) continue;
        if (stride > 4 && (gfids[i * stride + 4] & 0x02)) return false;
        return true;
    }
    return false;
}

bool CfgMark(uintptr_t base, SIZE_T rangeSize, uintptr_t offset) {
    SET_CFG_TARGET_REQ req{};
    req.TargetPid  = (HANDLE)(ULONG_PTR)g_Pid;
    req.RemoteBase = (PVOID)base;
    req.RangeSize  = rangeSize;
    req.Offset     = offset;
    DWORD br;
    return DeviceIoControl(g_Drv, IOCTL_CFG_SET_TARGET, &req, sizeof(req), &req, sizeof(req), &br, nullptr);
}

DWORD GetPid(const char* n) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{ sizeof(pe) };
    for (BOOL ok = Process32First(s, &pe); ok; ok = Process32Next(s, &pe))
        if (!_stricmp(pe.szExeFile, n)) { CloseHandle(s); return pe.th32ProcessID; }
    CloseHandle(s); return 0;
}

MODULEENTRY32 GetMod(DWORD p, const char* m) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, p);
    if (s == INVALID_HANDLE_VALUE) return {};
    MODULEENTRY32 me{ sizeof(me) };
    for (BOOL ok = Module32First(s, &me); ok; ok = Module32Next(s, &me))
        if (!_stricmp(me.szModule, m)) { CloseHandle(s); return me; }
    CloseHandle(s); return {};
}

uintptr_t GetProc(uintptr_t b, const char* n) {
    auto d  = Read<IMAGE_DOS_HEADER>(b);
    auto nt = Read<IMAGE_NT_HEADERS>(b + d.e_lfanew);
    auto& e = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!e.VirtualAddress || !e.Size) return 0;
    auto ex = Read<IMAGE_EXPORT_DIRECTORY>(b + e.VirtualAddress);
    std::vector<DWORD> names(ex.NumberOfNames), fns(ex.NumberOfFunctions);
    std::vector<WORD>  ords(ex.NumberOfNames);
    if (!Read(b + ex.AddressOfNames,        names.data(), 4 * names.size()) ||
        !Read(b + ex.AddressOfNameOrdinals, ords.data(),  2 * ords.size())  ||
        !Read(b + ex.AddressOfFunctions,    fns.data(),   4 * fns.size()))
        return 0;
    char buf[256];
    for (size_t i = 0; i < names.size(); ++i) {
        if (!Read(b + names[i], buf, 256)) continue;
        buf[255] = 0;
        if (!strcmp(buf, n)) {
            WORD ord = ords[i];
            if (ord >= fns.size()) return 0;
            return b + fns[ord];
        }
    }
    return 0;
}

uintptr_t GetHbk(uintptr_t j) {
    for (uintptr_t i = 0; i < 0x400; i += 0x10) {
        uintptr_t b = Read<uintptr_t>(j + i);
        if (!b) continue;
        if (Read<int>(b + 0x28) < 16) {
            if (Read<std::string>(b + 0x18) == "Heartbeat") return b;
        }
    }
    return 0;
}

uintptr_t FindJob(uintptr_t jobsArr, const char* name) {
    size_t expectedLen = strlen(name);
    for (uintptr_t i = 0; i < 0x400; i += 0x10) {
        uintptr_t b = Read<uintptr_t>(jobsArr + i);
        if (!b) continue;
        size_t len = (size_t)Read<uint64_t>(b + 0x28);
        if (len != expectedLen) continue;
        char buf[64] = {};
        if (expectedLen >= sizeof(buf)) continue;
        if (len < 16) {
            Read(b + 0x18, buf, len);
        } else {
            uintptr_t heapPtr = Read<uintptr_t>(b + 0x18);
            if (heapPtr) Read(heapPtr, buf, len);
        }
        if (!strcmp(buf, name)) return b;
    }
    return 0;
}

std::vector<BYTE> ExtSc(uintptr_t f) {
    MEMORY_BASIC_INFORMATION m;
    VirtualQuery((void*)f, &m, sizeof(m));
    std::vector<BYTE> sc;
    sc.reserve(4096);
    size_t limit = m.RegionSize;
    for (size_t i = 0; i < limit; ++i) {
        BYTE v = *(BYTE*)(f + i);
        sc.push_back(v);
        if (i >= 2 && sc[i] == 0xCC && sc[i-1] == 0xCC && sc[i-2] == 0xCC)
            break;
    }
    return sc;
}

void RepSc(std::vector<BYTE>& d, uint64_t s, uint64_t r) {
    for (size_t i = 0; i + 9 < d.size(); ++i) {
        if ((d[i] == 0x48 || d[i] == 0x49) && d[i+1] >= 0xB8 && d[i+1] <= 0xBF) {
            uint64_t m = *(uint64_t*)(&d[i+2]);
            uint32_t o = *(uint32_t*)(&d[i+2]);
            if ((uint64_t)m - o == s) {
                uintptr_t nr = (uintptr_t)(r + o);
                memcpy(&d[i+2], &nr, 8);
            }
        }
    }
}
