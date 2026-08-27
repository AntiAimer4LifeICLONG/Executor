#ifndef KDLIBMODE

#include <Windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <filesystem>
#include <TlHelp32.h>

#include "kdmapper.hpp"
#include "utils.hpp"
#include "intel_driver.hpp"

#ifdef PDB_OFFSETS
#include "KDSymbolsHandler.h"
#endif

LONG WINAPI CrashHandler(EXCEPTION_POINTERS* ex) {
    if (ex && ex->ExceptionRecord)
        vLog(L"[!!] Crash @ 0x" << ex->ExceptionRecord->ExceptionAddress
            << L" code=0x" << std::hex << ex->ExceptionRecord->ExceptionCode << std::endl);
    else
        vLog(L"[!!] Crash" << std::endl);

    if (hdrv::hDev)
        hdrv::Stop();

    return EXCEPTION_EXECUTE_HANDLER;
}

int ParamIdx(const int argc, wchar_t** argv, const wchar_t* param) {
    size_t plen = wcslen(param);
    for (int i = 1; i < argc; i++) {
        if (wcslen(argv[i]) == plen + 1ull && _wcsicmp(&argv[i][1], param) == 0 && argv[i][0] == '/')
            return i;
        else if (wcslen(argv[i]) == plen + 2ull && _wcsicmp(&argv[i][2], param) == 0 && argv[i][0] == '-' && argv[i][1] == '-')
            return i;
    }
    return -1;
}

bool DeployHook(ULONG64* p1, ULONG64* p2, ULONG64 allocPtr, ULONG64 allocSz) {
    UNREFERENCED_PARAMETER(p1);
    UNREFERENCED_PARAMETER(p2);
    UNREFERENCED_PARAMETER(allocPtr);
    UNREFERENCED_PARAMETER(allocSz);
    vLog("[+] Pre-entry callback" << std::endl);
    return true;
}

DWORD ParentPid() {
    HANDLE snap;
    PROCESSENTRY32 pe32;
    DWORD ppid = 0, pid = GetCurrentProcessId();

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    __try {
        if (snap == INVALID_HANDLE_VALUE || snap == 0) __leave;
        ZeroMemory(&pe32, sizeof(pe32));
        pe32.dwSize = sizeof(pe32);
        if (!Process32First(snap, &pe32)) __leave;
        do {
            if (pe32.th32ProcessID == pid) {
                ppid = pe32.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snap, &pe32));
    }
    __finally {
        if (snap != INVALID_HANDLE_VALUE && snap != 0) CloseHandle(snap);
    }
    return ppid;
}

void PauseIfExplorer() {
    DWORD exPid = 0;
    GetWindowThreadProcessId(GetShellWindow(), &exPid);
    if (ParentPid() == exPid) {
        vLog(L"[+] Press enter to close" << std::endl);
        std::cin.get();
    }
}

void ShowUsage() {
    vLog(L"\r\n[!] Usage: mapper.exe [--free][--indPages][--PassAllocationPtr][--copy-header]");
#ifdef PDB_OFFSETS
    vLog(L"[--dontUpdateOffsets [--offsetsPath \"path\"]]");
#endif
    vLog(L" driver.sys" << std::endl);
    PauseIfExplorer();
}

int wmain(const int argc, wchar_t** argv) {
    SetUnhandledExceptionFilter(CrashHandler);

    bool bFree       = ParamIdx(argc, argv, L"free") > 0;
    bool bIndPages   = ParamIdx(argc, argv, L"indPages") > 0;
    bool bPassAlloc  = ParamIdx(argc, argv, L"PassAllocationPtr") > 0;
    bool bCopyHdr    = ParamIdx(argc, argv, L"copy-header") > 0;

    if (bFree)      vLog(L"[+] Free after entry enabled" << std::endl);
    if (bIndPages)  vLog(L"[+] Independent pages mode" << std::endl);
    if (bPassAlloc) vLog(L"[+] Pass alloc ptr enabled" << std::endl);
    if (bCopyHdr)   vLog(L"[+] Copy header enabled" << std::endl);

#ifdef PDB_OFFSETS
    bool bUpdate = !(ParamIdx(argc, argv, L"dontUpdateOffsets") > 0);
    int fpIdx = ParamIdx(argc, argv, L"offsetsPath");
    std::wstring offPath = vutil::AppDir() + L"\\offsets.ini";

    if (bUpdate && fpIdx > 0) {
        vLog("[-] --offsetsPath requires --dontUpdateOffsets" << std::endl);
        ShowUsage();
        return -1;
    }

    if (fpIdx > 0) {
        offPath = argv[fpIdx + 1];
        vLog("[+] Offsets path: " << offPath << std::endl);
    }
#endif

    int drvIdx = -1;
    for (int i = 1; i < argc; i++) {
        if (std::filesystem::path(argv[i]).extension().string().compare(".sys") == 0) {
            drvIdx = i;
            break;
        }
    }

    if (drvIdx <= 0) {
        ShowUsage();
        return -1;
    }

    const std::wstring drv_path = argv[drvIdx];

    if (!std::filesystem::exists(drv_path)) {
        vLog(L"[-] " << drv_path << L" not found" << std::endl);
        PauseIfExplorer();
        return -1;
    }

#ifdef PDB_OFFSETS
    if (!KDSymbolsHandler::GetInstance()->ReloadFile(offPath, bUpdate ? vutil::AppDir() + L"\\" + SYM_FROM_PDB_EXE : L"")) {
        vLog(L"[-] Symbol load failed" << std::endl);
        PauseIfExplorer();
        return -1;
    }
#endif

    if (!NT_SUCCESS(hdrv::Init())) {
        PauseIfExplorer();
        return -1;
    }

    std::vector<uint8_t> img = { 0 };
    if (!vutil::FileRead(drv_path, &img)) {
        vLog(L"[-] File read failed" << std::endl);
        hdrv::Stop();
        PauseIfExplorer();
        return -1;
    }

    drvm::AllocMode mode = drvm::AllocMode::Pool;
    if (bIndPages)
        mode = drvm::AllocMode::Pages;

    NTSTATUS ec = 0;
    if (!drvm::Deploy(img.data(), 0, 0, bFree, !bCopyHdr, mode, bPassAlloc, DeployHook, &ec)) {
        vLog(L"[-] Deploy failed: " << drv_path << std::endl);
        hdrv::Stop();
        PauseIfExplorer();
        return -1;
    }

    if (!NT_SUCCESS(hdrv::Stop()))
        vLog(L"[-] Unload warning" << std::endl);

    vLog(L"[+] Done" << std::endl);
}

#endif
