#include <iostream>
#include <vector>
#include <filesystem>
#include <io.h>
#include "Memory/Memory.hpp"
#include "Defs.hpp"
#include "Offsets.hpp"
#include "Loader/KMap.hpp"
#include "../srungoat.h"

HANDLE      g_Drv     = INVALID_HANDLE_VALUE;
DWORD       g_Pid     = 0;
uintptr_t   g_Shared  = 0;
std::string g_DllPath;

#ifdef _DEBUG
#define LOG_DBG(fmt, ...) printf("[d] " fmt "\n", ##__VA_ARGS__)
#define LOG(fmt, ...)     printf("[*] " fmt "\n", ##__VA_ARGS__)
#else
#define LOG_DBG(fmt, ...) ((void)0)
#define LOG(fmt, ...)     printf("[*] " fmt "\n", ##__VA_ARGS__)
#endif
#define ERR(fmt, ...) do { printf("[!] " fmt "\n", ##__VA_ARGS__); system("pause"); return 1; } while(0)

struct LIST_ENTRY_R { uintptr_t Flink; uintptr_t Blink; };
struct UNICODE_STRING_R { USHORT Length; USHORT MaxLength; ULONG pad; uintptr_t Buffer; };
struct LDR_ENTRY_R {
    LIST_ENTRY_R     InLoadOrderLinks;
    LIST_ENTRY_R     InMemoryOrderLinks;
    LIST_ENTRY_R     InInitializationOrderLinks;
    uintptr_t        DllBase;
    uintptr_t        EntryPoint;
    ULONG            SizeOfImage;
    ULONG            pad1;
    UNICODE_STRING_R FullDllName;
    UNICODE_STRING_R BaseDllName;
    ULONG            Flags;
};
static_assert(sizeof(LIST_ENTRY_R)     == 0x10, "");
static_assert(sizeof(UNICODE_STRING_R) == 0x10, "");

static int g_SavedStdout = -1;

static void SilenceStdout() {
#ifndef _DEBUG
    g_SavedStdout = _dup(_fileno(stdout));
    FILE* fp = nullptr;
    freopen_s(&fp, "NUL", "w", stdout);
#endif
}

static void RestoreStdout() {
#ifndef _DEBUG
    fflush(stdout);
    if (g_SavedStdout != -1) {
        _dup2(g_SavedStdout, _fileno(stdout));
        _close(g_SavedStdout);
        g_SavedStdout = -1;
    }
#endif
}

static void UnlinkLink(uintptr_t linkAddr) {
    LIST_ENTRY_R lk = Read<LIST_ENTRY_R>(linkAddr);
    if (!lk.Flink || !lk.Blink) return;
    Write<uintptr_t>(lk.Blink + 0, lk.Flink);
    Write<uintptr_t>(lk.Flink + 8, lk.Blink);
    Write<uintptr_t>(linkAddr + 0, linkAddr);
    Write<uintptr_t>(linkAddr + 8, linkAddr);
}

static uintptr_t FindLdrEntry(uintptr_t pebAddr, uintptr_t mod) {
    if (!pebAddr || !mod) return 0;
    uintptr_t ldrData = Read<uintptr_t>(pebAddr + 0x18);
    if (!ldrData) return 0;
    uintptr_t loadHead = ldrData + 0x10;
    LIST_ENTRY_R head = Read<LIST_ENTRY_R>(loadHead);
    uintptr_t cur = head.Flink;
    for (int safety = 0; cur && cur != loadHead && safety < 1024; ++safety) {
        LDR_ENTRY_R entry = Read<LDR_ENTRY_R>(cur);
        if (entry.DllBase == mod) return cur;
        cur = entry.InLoadOrderLinks.Flink;
    }
    return 0;
}

static uintptr_t FindModuleByName(uintptr_t pebAddr, const char* name) {
    if (!pebAddr || !name) return 0;
    uintptr_t ldrData = Read<uintptr_t>(pebAddr + 0x18);
    if (!ldrData) return 0;
    uintptr_t loadHead = ldrData + 0x10;
    LIST_ENTRY_R head = Read<LIST_ENTRY_R>(loadHead);
    uintptr_t cur = head.Flink;
    for (int safety = 0; cur && cur != loadHead && safety < 2048; ++safety) {
        LDR_ENTRY_R entry = Read<LDR_ENTRY_R>(cur);
        USHORT len = entry.BaseDllName.Length;
        if (len && entry.BaseDllName.Buffer && len < 520) {
            wchar_t wbuf[260] = {};
            size_t chars = len / 2;
            if (chars > 259) chars = 259;
            if (Read(entry.BaseDllName.Buffer, wbuf, chars * 2)) {
                char abuf[260] = {};
                for (size_t i = 0; i < chars; ++i)
                    abuf[i] = (wbuf[i] < 0x80) ? (char)wbuf[i] : '?';
                if (!_stricmp(abuf, name)) return entry.DllBase;
            }
        }
        cur = entry.InLoadOrderLinks.Flink;
    }
    return 0;
}

static void PrepareDll(uintptr_t pebAddr, uintptr_t mod) {
    (void)pebAddr; (void)mod;
}

#pragma optimize("", off)
#pragma runtime_checks("", off)
__declspec(safebuffers)
uintptr_t Hook(uintptr_t a1, double dt, uintptr_t a3) {
    auto s = (Shared*)0xDEADBEEFCAFEC0DEULL;
    if (s->Status == State::Inject) {
        s->Status = State::Wait;
        *(uintptr_t*)s->HbkJ = s->OVab;
        s->SetDllDir((const char*)s->DirVA);
        s->DebugStep = 1;
        HMODULE h = s->LdrEx((const char*)s->PathVA, NULL, 0x00001100);
        if (!h) h = s->Ldr((const char*)s->PathVA);
        s->Mod = (uintptr_t)h;
        if (!h) s->LastErr = s->GetErr();
        s->DebugStep = 2;
        State finalStatus = h ? State::Done : State::Fail;
        uintptr_t rc = s->OrgHbk(a1, dt, a3);
        s->Status = finalStatus;
        return rc;
    }
    return 0x80004001ULL;
}
#pragma runtime_checks("", restore)
#pragma optimize("", on)

struct DllInfo { uint64_t fileSize; uint32_t imageSize; uint16_t sections; uint32_t imports; bool ok; };

static std::vector<std::string> ListImports(const std::string& path) {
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
            if (rva >= sec->VirtualAddress &&
                rva < sec->VirtualAddress + sec->SizeOfRawData)
                return sec->PointerToRawData + (rva - sec->VirtualAddress);
        return 0;
    };

    DWORD impOff = rva2off(impDir.VirtualAddress);
    if (!impOff) return out;
    auto desc = (PIMAGE_IMPORT_DESCRIPTOR)(buf.data() + impOff);
    while (desc->Name) {
        DWORD nameOff = rva2off(desc->Name);
        if (!nameOff || nameOff >= buf.size()) break;
        out.emplace_back((char*)(buf.data() + nameOff));
        desc++;
    }
    return out;
}

static void DiagnoseImports(const std::string& dllPath) {
    auto imports = ListImports(dllPath);
    auto dir = std::filesystem::path(dllPath).parent_path().wstring();

    SetDllDirectoryW(dir.c_str());
    int badCount = 0;
    for (const auto& imp : imports) {
        HMODULE h = LoadLibraryExA(imp.c_str(), NULL,
                                   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                   LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                   LOAD_LIBRARY_SEARCH_USER_DIRS);
        if (h) {
            FreeLibrary(h);
            LOG_DBG("  [OK] %s", imp.c_str());
        } else {
            DWORD err = GetLastError();
            const char* hint = "";
            if (err == 126) hint = " (NOT FOUND - drop next to yubx.dll or in System32)";
            else if (err == 193) hint = " (WRONG ARCH - this DLL is x86, need x64 version)";
            else if (err == 1114) hint = " (DLL_INIT_FAILED)";
            printf("[!]   BAD: %s  err=0x%X%s\n", imp.c_str(), err, hint);
            badCount++;
        }
    }
    SetDllDirectoryW(NULL);
    if (badCount)
        printf("[!] %d of %zu imports are unloadable. Drop missing/x64 versions next to yubx.dll.\n",
               badCount, imports.size());
}

static DllInfo ValidateDll(const std::string& path) {
    DllInfo info{};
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

    info.imageSize = nt->OptionalHeader.SizeOfImage;
    info.sections  = nt->FileHeader.NumberOfSections;
    info.imports   = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size /
                     sizeof(IMAGE_IMPORT_DESCRIPTOR);
    info.ok = true;
    return info;
}

int main() {
    BUG_IDA;

    auto dir = std::filesystem::current_path();
    g_DllPath = (dir / "yubx.dll").string();
    if (!std::filesystem::exists(g_DllPath))          ERR("yubx.dll not found");
    if (!std::filesystem::exists(dir / "driver.sys")) ERR("driver.sys not found");

    g_Pid = GetPid("RobloxPlayerBeta.exe");
    if (!g_Pid) ERR("RobloxPlayerBeta.exe not running");
    LOG_DBG("Roblox PID %lu", g_Pid);

    DllInfo dll = ValidateDll(g_DllPath);
    if (!dll.ok) ERR("yubx.dll is not a valid x64 DLL (bad PE / wrong arch / no DllMain)");

    LOG("Preparing yubx.dll (%.2f MB, %u sections, %u imports, image=0x%X)",
        dll.fileSize / (1024.0 * 1024.0), dll.sections, dll.imports, dll.imageSize);

    HMODULE peTest = LoadLibraryExA(g_DllPath.c_str(), NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!peTest) {
        DWORD err = GetLastError();
        char msg[512] = "";
        FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, err, 0, msg, sizeof(msg), NULL);
        ERR("yubx.dll PE structure invalid (LoadLibraryEx err=0x%X): %s", err, msg);
    }
    FreeLibrary(peTest);
    LOG_DBG("PE structure check passed");

    SilenceStdout();
    bool mapOk = kmap::Map((dir / "driver.sys").wstring(), L"");
    RestoreStdout();
    if (!mapOk) ERR("Kernel driver map failed");

    for (int i = 0; g_Drv == INVALID_HANDLE_VALUE; i++) {
        g_Drv = CreateFileW(L"\\\\.\\rbxdrv", 0xC0000000, 3, NULL, 3, 0, NULL);
        if (g_Drv == INVALID_HANDLE_VALUE) {
            if (i > 50) ERR("Device unavailable");
            Sleep(100);
        }
    }
    LOG_DBG("Driver ready");
    BUG_IDA;

    uintptr_t rbBase = (uintptr_t)GetMod(g_Pid, "RobloxPlayerBeta.exe").modBaseAddr;
    uintptr_t deBase = (uintptr_t)GetMod(g_Pid, "devenum.dll").modBaseAddr;
    uintptr_t k3Base = (uintptr_t)GetMod(g_Pid, "KERNEL32.dll").modBaseAddr;
    uintptr_t ntBase = (uintptr_t)GetMod(g_Pid, "ntdll.dll").modBaseAddr;
    if (!rbBase || !deBase || !k3Base || !ntBase) ERR("Required bases not found");
    LOG_DBG("Roblox @ 0x%llX  devenum @ 0x%llX", rbBase, deBase);
    LOG_DBG("ntdll  @ 0x%llX  kernel32 @ 0x%llX", ntBase, k3Base);
    BUG_IDA;

    LOG_DBG("Unhooking NtCreateSection");
    uintptr_t ntCS = GetProc(ntBase, "NtCreateSection");
    if (!ntCS) ERR("NtCreateSection not found in target ntdll");

    auto pLocalCS = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateSection");
    if (!pLocalCS) ERR("Local NtCreateSection lookup failed");

    constexpr size_t kProl = 15;
    BYTE clean[kProl], hooked[kProl];
    memcpy(clean, (const void*)pLocalCS, kProl);
    if (clean[0] != 0x4C || clean[1] != 0x8B || clean[2] != 0xD1 || clean[3] != 0xB8)
        ERR("Local ntdll prologue unexpected");
    if (!Read(ntCS, hooked, kProl)) ERR("Failed to read remote prologue");

    LOG_DBG("Hook bytes  : %02X %02X %02X %02X %02X", hooked[0], hooked[1], hooked[2], hooked[3], hooked[4]);
    LOG_DBG("Clean bytes : %02X %02X %02X %02X %02X", clean[0], clean[1], clean[2], clean[3], clean[4]);
    BUG_IDA;

    Prot(ntCS, kProl, PAGE_EXECUTE_READWRITE);
    if (!Write(ntCS, clean, kProl)) ERR("Failed to write clean prologue");
    LOG_DBG("NtCreateSection unhooked");
    BUG_IDA;

    g_Shared = Alloc(0x1000, PAGE_READWRITE);
    if (!g_Shared) ERR("Shared alloc failed");
    uintptr_t pathVA = g_Shared + sizeof(Shared);
    if (!Write(pathVA, g_DllPath.c_str(), g_DllPath.size() + 1))
        ERR("Failed to write path");
    std::string dirStr = std::filesystem::path(g_DllPath).parent_path().string();
    uintptr_t dirVA = pathVA + g_DllPath.size() + 1;
    if (!Write(dirVA, dirStr.c_str(), dirStr.size() + 1))
        ERR("Failed to write dir");
    LOG_DBG("Shared @ 0x%llX  Path @ 0x%llX  Dir @ 0x%llX", g_Shared, pathVA, dirVA);
    BUG_IDA;

    uintptr_t jobs = Read<uintptr_t>(Read<uintptr_t>(rbBase + offs::Sched) + offs::Jobs);
    static const char* kJobName = "Heartbeat"; // WaitingHybridScriptsJob
    uintptr_t hbkJ = FindJob(jobs, kJobName);
    const char* usingJob = kJobName;
    if (!hbkJ) { hbkJ = GetHbk(jobs); usingJob = "Heartbeat"; }
    if (!hbkJ) ERR("No suitable job found - offsets outdated");
    LOG_DBG("Using job '%s' @ 0x%llX", usingJob, hbkJ);

    uintptr_t oVab = Read<uintptr_t>(hbkJ);
    uintptr_t oHbk = Read<uintptr_t>(oVab + 8);
    uintptr_t nVab = Alloc(0x300, PAGE_READWRITE);
    if (!nVab) ERR("vtable alloc failed");
    for (uintptr_t i = 0; i < 0x300; i += 8)
        Write<uintptr_t>(nVab + i, Read<uintptr_t>(oVab + i));
    LOG_DBG("Vtable cloned to 0x%llX", nVab);

    auto pLdr      = (fLdr)      GetProc(k3Base, "LoadLibraryA");
    auto pLdrEx    = (fLdrEx)    GetProc(k3Base, "LoadLibraryExA");
    auto pErr      = (fGetErr)   GetProc(k3Base, "GetLastError");
    auto pCT       = (fCT)       GetProc(k3Base, "CreateThread");
    auto pCH       = (fCH)       GetProc(k3Base, "CloseHandle");
    auto pSetDir   = (fSetDllDir)GetProc(k3Base, "SetDllDirectoryA");
    if (!pLdr || !pLdrEx || !pErr || !pCT || !pCH || !pSetDir)
        ERR("Required kernel32 export not found");
    LOG_DBG("OrgHbk @ 0x%llX  LoadLibraryA @ 0x%llX  CreateThread @ 0x%llX",
            oHbk, (uintptr_t)pLdr, (uintptr_t)pCT);

    Shared loc{};
    loc.OrgHbk    = (fHbk)oHbk;
    loc.Ldr       = pLdr;
    loc.LdrEx     = pLdrEx;
    loc.GetErr    = pErr;
    loc.CT        = pCT;
    loc.CH        = pCH;
    loc.SetDllDir = pSetDir;
    loc.PathVA    = pathVA;
    loc.DirVA     = dirVA;
    loc.HbkJ      = hbkJ;
    loc.OVab      = oVab;
    loc.Status    = State::Inject;
    Write(g_Shared, &loc, sizeof(Shared));

    uintptr_t scBase = GetProc(deBase, "DllGetClassObject");
    if (!scBase) ERR("DllGetClassObject not found in devenum.dll");
    LOG_DBG("Shellcode site @ 0x%llX (devenum!DllGetClassObject)", scBase);

    std::vector<BYTE> sc = ExtSc((uintptr_t)Hook);
    RepSc(sc, 0xDEADBEEF00000000ULL, g_Shared - 0xCAFEC0DEULL);
    LOG_DBG("Shellcode size: %zu bytes", sc.size());
    if (sc.size() > 0x400) ERR("Shellcode too large: %zu", sc.size());

    std::vector<BYTE> origBytes(sc.size());
    if (!Read(scBase, origBytes.data(), origBytes.size()))
        ERR("Failed to snapshot original devenum bytes");

    if (!Write(scBase, sc.data(), sc.size())) ERR("Shellcode write failed");
    LOG_DBG("Shellcode written, originals snapshotted (%zu bytes)", sc.size());

#ifdef _DEBUG
    {
        std::vector<BYTE> chk(sc.size());
        Read(scBase, chk.data(), chk.size());
        for (size_t i = 0; i + 7 < chk.size(); ++i) {
            if (chk[i]==0xDE && chk[i+1]==0xC0 && chk[i+2]==0xFE && chk[i+3]==0xCA &&
                chk[i+4]==0xEF && chk[i+5]==0xBE && chk[i+6]==0xAD && chk[i+7]==0xDE) {
                LOG_DBG("WARNING: sentinel NOT patched at sc[%zu]", i);
                break;
            }
        }
    }
#endif

    LOG("Loading via %s", usingJob);
    Write<uintptr_t>(nVab + 8, scBase);
    Write<uintptr_t>(hbkJ, nVab);

    uintptr_t peb = GetPeb();
    LOG_DBG("Target PEB @ 0x%llX", peb);

    bool done = false;
    uintptr_t mod = 0;
    constexpr DWORD kTimeoutMs = 60000;
    for (DWORD t = 0; t < kTimeoutMs; t += 10) {
        State cur = Read<State>(g_Shared + offsetof(Shared, Status));
        if (cur == State::Done) {
            mod = Read<uintptr_t>(g_Shared + offsetof(Shared, Mod));
            done = (mod != 0);
            break;
        }
        if (cur == State::Fail) { done = false; break; }
        if ((t % 1000) == 0) {
            DWORD step = Read<DWORD>(g_Shared + offsetof(Shared, DebugStep));
            LOG_DBG("t=%u State=%d Step=%u", t, (int)cur, step);
        }
        Sleep(10);
    }

    Sleep(250);
    Write(scBase, origBytes.data(), origBytes.size());

    if (!done) {
        State cur     = Read<State>(g_Shared + offsetof(Shared, Status));
        DWORD step    = Read<DWORD>(g_Shared + offsetof(Shared, DebugStep));
        DWORD lastErr = Read<DWORD>(g_Shared + offsetof(Shared, LastErr));
        if (step == 0) Write<uintptr_t>(hbkJ, oVab);
        Write(ntCS, hooked, kProl);
        CloseHandle(g_Drv);
        char msg[512] = "(no description)";
        if (lastErr)
            FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                           NULL, lastErr, 0, msg, sizeof(msg), NULL);
        if (cur == State::Fail && step == 2) {
            printf("[!] LoadLibraryA failed in target. GetLastError=0x%X (%lu) - %s\n",
                   lastErr, lastErr, msg);
            printf("[!] Diagnosing yubx.dll imports...\n");
            DiagnoseImports(g_DllPath);
            ERR("Fix the [BAD] entries above (drop x64 DLLs next to yubx.dll), then re-run.");
        }
        ERR("Injection failed: State=%d Step=%u LastErr=0x%X", (int)cur, step, lastErr);
    }

    LOG_DBG("Module loaded @ 0x%llX", mod);

    if (mod) PrepareDll(peb, mod);

    if (!Write(ntCS, hooked, kProl))
        LOG_DBG("Failed to restore Roblox NtCreateSection hook");

    LOG_DBG("Cleaning up");
    Sleep(100);

    std::vector<BYTE> zPath(g_DllPath.size() + 1, 0);
    Write(pathVA, zPath.data(), zPath.size());

    std::vector<BYTE> zShared(sizeof(Shared), 0);
    Write(g_Shared, zShared.data(), zShared.size());

    CloseHandle(g_Drv);
    LOG("Injected");
    return 0;
}
