#include <iostream>
#include <vector>
#include <filesystem>
#include <io.h>
#include "Memory.hpp"
#include "Defs.hpp"
#include "Offsets.hpp"
#include "KMap.hpp"
#include "../srungoat.h"

HANDLE      g_Dev    = INVALID_HANDLE_VALUE;
DWORD       g_Pid    = 0;
uintptr_t   g_Ctx    = 0;
std::string g_Path;

#ifdef _DEBUG
#define LOG_DBG(fmt, ...) printf("[d] " fmt "\n", ##__VA_ARGS__)
#define LOG(fmt, ...)     printf("[*] " fmt "\n", ##__VA_ARGS__)
#else
#define LOG_DBG(fmt, ...) ((void)0)
#define LOG(fmt, ...)     printf("[*] " fmt "\n", ##__VA_ARGS__)
#endif
#define ERR(fmt, ...) do { printf("[!] " fmt "\n", ##__VA_ARGS__); system("pause"); return 1; } while(0)

struct LE_R   { uintptr_t Flink; uintptr_t Blink; };
struct US_R   { USHORT Length; USHORT MaxLength; ULONG pad; uintptr_t Buffer; };
struct LDR_R  {
    LE_R     InLoadOrderLinks;
    LE_R     InMemoryOrderLinks;
    LE_R     InInitializationOrderLinks;
    uintptr_t DllBase;
    uintptr_t EntryPoint;
    ULONG     SizeOfImage;
    ULONG     pad1;
    US_R      FullDllName;
    US_R      BaseDllName;
    ULONG     Flags;
};
static_assert(sizeof(LE_R) == 0x10, "");
static_assert(sizeof(US_R) == 0x10, "");

static int g_StdSave = -1;

static void MuteOut() {
#ifndef _DEBUG
    g_StdSave = _dup(_fileno(stdout));
    FILE* fp = nullptr;
    freopen_s(&fp, "NUL", "w", stdout);
#endif
}

static void UnmuteOut() {
#ifndef _DEBUG
    fflush(stdout);
    if (g_StdSave != -1) {
        _dup2(g_StdSave, _fileno(stdout));
        _close(g_StdSave);
        g_StdSave = -1;
    }
#endif
}

static void UnlinkEntry(uintptr_t addr) {
    LE_R lk = Rd<LE_R>(addr);
    if (!lk.Flink || !lk.Blink) return;
    Wr<uintptr_t>(lk.Blink + 0, lk.Flink);
    Wr<uintptr_t>(lk.Flink + 8, lk.Blink);
    Wr<uintptr_t>(addr + 0, addr);
    Wr<uintptr_t>(addr + 8, addr);
}

static uintptr_t LdrByBase(uintptr_t peb, uintptr_t base) {
    if (!peb || !base) return 0;
    uintptr_t ldr = Rd<uintptr_t>(peb + 0x18);
    if (!ldr) return 0;
    uintptr_t head = ldr + 0x10;
    LE_R h = Rd<LE_R>(head);
    uintptr_t cur = h.Flink;
    for (int i = 0; cur && cur != head && i < 1024; ++i) {
        LDR_R e = Rd<LDR_R>(cur);
        if (e.DllBase == base) return cur;
        cur = e.InLoadOrderLinks.Flink;
    }
    return 0;
}

static uintptr_t LdrByName(uintptr_t peb, const char* name) {
    if (!peb || !name) return 0;
    uintptr_t ldr = Rd<uintptr_t>(peb + 0x18);
    if (!ldr) return 0;
    uintptr_t head = ldr + 0x10;
    LE_R h = Rd<LE_R>(head);
    uintptr_t cur = h.Flink;
    for (int i = 0; cur && cur != head && i < 2048; ++i) {
        LDR_R e = Rd<LDR_R>(cur);
        USHORT len = e.BaseDllName.Length;
        if (len && e.BaseDllName.Buffer && len < 520) {
            wchar_t wbuf[260] = {};
            size_t  nc = len / 2;
            if (nc > 259) nc = 259;
            if (Rd(e.BaseDllName.Buffer, wbuf, nc * 2)) {
                char abuf[260] = {};
                for (size_t j = 0; j < nc; ++j)
                    abuf[j] = (wbuf[j] < 0x80) ? (char)wbuf[j] : '?';
                if (!_stricmp(abuf, name)) return e.DllBase;
            }
        }
        cur = e.InLoadOrderLinks.Flink;
    }
    return 0;
}

static void PostLoad(uintptr_t peb, uintptr_t base) {
    (void)peb; (void)base;
}

#pragma optimize("", off)
#pragma runtime_checks("", off)
__declspec(safebuffers)
uintptr_t Hook(uintptr_t a1, double dt, uintptr_t a3) {
    auto s = (Ctx*)0xDEADBEEFCAFEC0DEULL;
    if (s->State == Phase::Load) {
        s->State = Phase::Pend;
        *(uintptr_t*)s->HbPtr = s->OldVtab;
        s->DirSet((const char*)s->DirPtr);
        s->Step = 1;
        HMODULE h = s->DLoadEx((const char*)s->PathPtr, NULL, 0x00001100);
        if (!h) h = s->DLoad((const char*)s->PathPtr);
        s->ModBase = (uintptr_t)h;
        if (!h) s->ErrCode = s->FetchErr();
        s->Step = 2;
        Phase final = h ? Phase::Ready : Phase::Dead;
        uintptr_t rc = s->BaseHb(a1, dt, a3);
        s->State = final;
        return rc;
    }
    return 0x80004001ULL;
}
#pragma runtime_checks("", restore)
#pragma optimize("", on)

struct ModInfo { uint64_t fileSize; uint32_t imgSize; uint16_t sections; uint32_t imports; bool ok; };

static std::vector<std::string> GetImports(const std::string& path) {
    std::vector<std::string> out;
    HANDLE hf = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER sz{};
    GetFileSizeEx(hf, &sz);
    if (sz.QuadPart < 0x400 || sz.QuadPart > 0x10000000) { CloseHandle(hf); return out; }
    std::vector<BYTE> buf((size_t)sz.QuadPart);
    DWORD br = 0;
    ReadFile(hf, buf.data(), (DWORD)buf.size(), &br, NULL);
    CloseHandle(hf);
    if (br < buf.size()) return out;

    auto dos = (PIMAGE_DOS_HEADER)buf.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    auto nt = (PIMAGE_NT_HEADERS)(buf.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;
    auto& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!impDir.VirtualAddress) return out;

    auto rva2off = [&](DWORD rva) -> DWORD {
        auto sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++)
            if (rva >= sec->VirtualAddress && rva < sec->VirtualAddress + sec->SizeOfRawData)
                return sec->PointerToRawData + (rva - sec->VirtualAddress);
        return 0;
    };

    DWORD ioff = rva2off(impDir.VirtualAddress);
    if (!ioff) return out;
    auto desc = (PIMAGE_IMPORT_DESCRIPTOR)(buf.data() + ioff);
    while (desc->Name) {
        DWORD noff = rva2off(desc->Name);
        if (!noff || noff >= buf.size()) break;
        out.emplace_back((char*)(buf.data() + noff));
        desc++;
    }
    return out;
}

static void CheckImports(const std::string& dllPath) {
    auto imports = GetImports(dllPath);
    auto dir = std::filesystem::path(dllPath).parent_path().wstring();
    SetDllDirectoryW(dir.c_str());
    int bad = 0;
    for (const auto& imp : imports) {
        HMODULE h = LoadLibraryExA(imp.c_str(), NULL,
                                   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                   LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                   LOAD_LIBRARY_SEARCH_USER_DIRS);
        if (h) { FreeLibrary(h); LOG_DBG("  [OK] %s", imp.c_str()); }
        else {
            DWORD err = GetLastError();
            const char* hint = "";
            if (err == 126)  hint = " (NOT FOUND)";
            else if (err == 193) hint = " (WRONG ARCH)";
            else if (err == 1114) hint = " (DLL_INIT_FAILED)";
            printf("[!] BAD: %s  err=0x%X%s\n", imp.c_str(), err, hint);
            bad++;
        }
    }
    SetDllDirectoryW(NULL);
    if (bad)
        printf("[!] %d/%zu imports unloadable\n", bad, imports.size());
}

static ModInfo ValidateMod(const std::string& path) {
    ModInfo info{};
    HANDLE hf = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return info;

    LARGE_INTEGER sz{};
    GetFileSizeEx(hf, &sz);
    info.fileSize = (uint64_t)sz.QuadPart;
    if (info.fileSize < 0x400) { CloseHandle(hf); return info; }

    BYTE hdr[0x1000]{};
    DWORD br = 0;
    DWORD toRead = (info.fileSize < sizeof(hdr)) ? (DWORD)info.fileSize : (DWORD)sizeof(hdr);
    ReadFile(hf, hdr, toRead, &br, NULL);
    CloseHandle(hf);
    if (br < sizeof(IMAGE_DOS_HEADER)) return info;

    auto dos = (PIMAGE_DOS_HEADER)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return info;
    if (dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > br) return info;

    auto nt = (PIMAGE_NT_HEADERS)(hdr + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return info;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return info;
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) return info;
    if (!nt->OptionalHeader.AddressOfEntryPoint) return info;

    info.imgSize  = nt->OptionalHeader.SizeOfImage;
    info.sections = nt->FileHeader.NumberOfSections;
    info.imports  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    info.ok       = true;
    return info;
}

int main() {
    BUG_IDA;

    auto dir = std::filesystem::current_path();
    g_Path = (dir / "oxygen.dll").string();
    if (!std::filesystem::exists(g_Path))             ERR("oxygen.dll not found");
    if (!std::filesystem::exists(dir / "driver.sys")) ERR("driver.sys not found");

    g_Pid = Pid("RobloxPlayerBeta.exe");
    if (!g_Pid) ERR("RobloxPlayerBeta.exe not running");
    LOG_DBG("PID %lu", g_Pid);

    ModInfo mi = ValidateMod(g_Path);
    if (!mi.ok) ERR("oxygen.dll is not a valid x64 DLL");

    LOG("oxygen.dll %.2f MB  %u sections  %u imports  image=0x%X",
        mi.fileSize / (1024.0 * 1024.0), mi.sections, mi.imports, mi.imgSize);

    HMODULE peCheck = LoadLibraryExA(g_Path.c_str(), NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!peCheck) {
        DWORD err = GetLastError();
        char msg[512] = "";
        FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, err, 0, msg, sizeof(msg), NULL);
        ERR("PE invalid (err=0x%X): %s", err, msg);
    }
    FreeLibrary(peCheck);

    MuteOut();
    bool ok = ldr::Deploy((dir / "driver.sys").wstring(), L"");
    UnmuteOut();
    if (!ok) ERR("Driver map failed");

    for (int i = 0; g_Dev == INVALID_HANDLE_VALUE; i++) {
        g_Dev = CreateFileW(L"\\\\.\\vxcore", 0xC0000000, 3, NULL, 3, 0, NULL);
        if (g_Dev == INVALID_HANDLE_VALUE) {
            if (i > 50) ERR("Device unavailable");
            Sleep(100);
        }
    }
    LOG_DBG("Device ready");
    BUG_IDA;

    uintptr_t rbBase = (uintptr_t)Mod(g_Pid, "RobloxPlayerBeta.exe").modBaseAddr;
    uintptr_t deBase = (uintptr_t)Mod(g_Pid, "devenum.dll").modBaseAddr;
    uintptr_t k3Base = (uintptr_t)Mod(g_Pid, "KERNEL32.dll").modBaseAddr;
    uintptr_t ntBase = (uintptr_t)Mod(g_Pid, "ntdll.dll").modBaseAddr;
    if (!rbBase || !deBase || !k3Base || !ntBase) ERR("Module bases not found");
    LOG_DBG("Roblox=0x%llX devenum=0x%llX ntdll=0x%llX k32=0x%llX", rbBase, deBase, ntBase, k3Base);
    BUG_IDA;

    uintptr_t ntCS = Proc(ntBase, "NtCreateSection");
    if (!ntCS) ERR("NtCreateSection not in target ntdll");

    auto pLocal = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateSection");
    if (!pLocal) ERR("Local NtCreateSection not found");

    constexpr size_t kProl = 15;
    BYTE clean[kProl], hooked[kProl];
    memcpy(clean, (const void*)pLocal, kProl);
    if (clean[0] != 0x4C || clean[1] != 0x8B || clean[2] != 0xD1 || clean[3] != 0xB8)
        ERR("Unexpected local ntdll prologue");
    if (!Rd(ntCS, hooked, kProl)) ERR("Remote prologue read failed");

    Protect(ntCS, kProl, PAGE_EXECUTE_READWRITE);
    if (!Wr(ntCS, clean, kProl)) ERR("Prologue write failed");
    LOG_DBG("NtCreateSection unhooked");
    BUG_IDA;

    g_Ctx = Alloc(0x1000, PAGE_READWRITE);
    if (!g_Ctx) ERR("Context alloc failed");
    uintptr_t pathPtr = g_Ctx + sizeof(Ctx);
    if (!Wr(pathPtr, g_Path.c_str(), g_Path.size() + 1))
        ERR("Path write failed");
    std::string dirStr = std::filesystem::path(g_Path).parent_path().string();
    uintptr_t dirPtr = pathPtr + g_Path.size() + 1;
    if (!Wr(dirPtr, dirStr.c_str(), dirStr.size() + 1))
        ERR("Dir write failed");
    LOG_DBG("Ctx=0x%llX Path=0x%llX Dir=0x%llX", g_Ctx, pathPtr, dirPtr);
    BUG_IDA;

    uintptr_t jobs = Rd<uintptr_t>(Rd<uintptr_t>(rbBase + rb::taskSched) + rb::jobList);
    static const char* kJob = "Heartbeat";
    uintptr_t hbPtr = Job(jobs, kJob);
    if (!hbPtr) { hbPtr = Hb(jobs); }
    if (!hbPtr) ERR("No job found — offsets outdated");
    LOG_DBG("Job @ 0x%llX", hbPtr);

    uintptr_t oVtab = Rd<uintptr_t>(hbPtr);
    uintptr_t oHb   = Rd<uintptr_t>(oVtab + 8);
    uintptr_t nVtab = Alloc(0x300, PAGE_READWRITE);
    if (!nVtab) ERR("Vtable alloc failed");
    for (uintptr_t i = 0; i < 0x300; i += 8)
        Wr<uintptr_t>(nVtab + i, Rd<uintptr_t>(oVtab + i));
    LOG_DBG("Vtable cloned to 0x%llX", nVtab);

    auto pDLoad  = (tDLoad)  Proc(k3Base, "LoadLibraryA");
    auto pDLoadEx= (tDLoadEx)Proc(k3Base, "LoadLibraryExA");
    auto pFErr   = (tFErr)   Proc(k3Base, "GetLastError");
    auto pThCr   = (tThCr)   Proc(k3Base, "CreateThread");
    auto pThCl   = (tThCl)   Proc(k3Base, "CloseHandle");
    auto pDirSet = (tDirSet) Proc(k3Base, "SetDllDirectoryA");
    if (!pDLoad || !pDLoadEx || !pFErr || !pThCr || !pThCl || !pDirSet)
        ERR("Kernel32 export missing");

    Ctx loc{};
    loc.BaseHb   = (tHb)oHb;
    loc.DLoad    = pDLoad;
    loc.DLoadEx  = pDLoadEx;
    loc.FetchErr = pFErr;
    loc.ThCreate = pThCr;
    loc.ThClose  = pThCl;
    loc.DirSet   = pDirSet;
    loc.PathPtr  = pathPtr;
    loc.DirPtr   = dirPtr;
    loc.HbPtr    = hbPtr;
    loc.OldVtab  = oVtab;
    loc.State    = Phase::Load;
    Wr(g_Ctx, &loc, sizeof(Ctx));

    uintptr_t scSite = Proc(deBase, "DllGetClassObject");
    if (!scSite) ERR("DllGetClassObject not in devenum.dll");
    LOG_DBG("SC site @ 0x%llX", scSite);

    std::vector<BYTE> sc = Pull((uintptr_t)Hook);
    Patch(sc, 0xDEADBEEF00000000ULL, g_Ctx - 0xCAFEC0DEULL);
    if (sc.size() > 0x400) ERR("SC too large: %zu", sc.size());

    std::vector<BYTE> orig(sc.size());
    if (!Rd(scSite, orig.data(), orig.size()))
        ERR("Original bytes read failed");

    if (!Wr(scSite, sc.data(), sc.size())) ERR("SC write failed");
    LOG_DBG("SC written (%zu bytes)", sc.size());

    LOG("Loading");
    Wr<uintptr_t>(nVtab + 8, scSite);
    Wr<uintptr_t>(hbPtr, nVtab);

    uintptr_t peb = Peb();
    LOG_DBG("PEB @ 0x%llX", peb);

    bool done = false;
    uintptr_t loaded = 0;
    for (DWORD t = 0; t < 60000; t += 10) {
        Phase cur = Rd<Phase>(g_Ctx + offsetof(Ctx, State));
        if (cur == Phase::Ready) {
            loaded = Rd<uintptr_t>(g_Ctx + offsetof(Ctx, ModBase));
            done   = (loaded != 0);
            break;
        }
        if (cur == Phase::Dead) { done = false; break; }
        if ((t % 1000) == 0) {
            DWORD step = Rd<DWORD>(g_Ctx + offsetof(Ctx, Step));
            LOG_DBG("t=%u state=%d step=%u", t, (int)cur, step);
        }
        Sleep(10);
    }

    Sleep(250);
    Wr(scSite, orig.data(), orig.size());

    if (!done) {
        Phase cur   = Rd<Phase>(g_Ctx + offsetof(Ctx, State));
        DWORD step  = Rd<DWORD>(g_Ctx + offsetof(Ctx, Step));
        DWORD ec    = Rd<DWORD>(g_Ctx + offsetof(Ctx, ErrCode));
        if (step == 0) Wr<uintptr_t>(hbPtr, oVtab);
        Wr(ntCS, hooked, kProl);
        CloseHandle(g_Dev);
        char msg[512] = "(none)";
        if (ec) FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                               NULL, ec, 0, msg, sizeof(msg), NULL);
        if (cur == Phase::Dead && step == 2) {
            printf("[!] LoadLibrary failed. err=0x%X - %s\n", ec, msg);
            printf("[!] Checking imports...\n");
            CheckImports(g_Path);
            ERR("Fix the BAD entries above then re-run");
        }
        ERR("Failed: state=%d step=%u err=0x%X", (int)cur, step, ec);
    }

    LOG_DBG("Loaded @ 0x%llX", loaded);
    if (loaded) PostLoad(peb, loaded);

    if (!Wr(ntCS, hooked, kProl))
        LOG_DBG("NtCreateSection restore failed");

    Sleep(100);
    std::vector<BYTE> zPath(g_Path.size() + 1, 0);
    Wr(pathPtr, zPath.data(), zPath.size());
    std::vector<BYTE> zCtx(sizeof(Ctx), 0);
    Wr(g_Ctx, zCtx.data(), zCtx.size());

    CloseHandle(g_Dev);
    LOG("Done");
    return 0;
}
