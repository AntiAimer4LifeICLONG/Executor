#pragma once
#include <Windows.h>
#include <winternl.h>
#include <string>
#include <filesystem>

#pragma comment(lib, "ntdll.lib")

extern "C" NTSTATUS NTAPI NtLoadDriver(PUNICODE_STRING);
extern "C" NTSTATUS NTAPI NtUnloadDriver(PUNICODE_STRING);
extern "C" NTSTATUS NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);

namespace drv
{
    constexpr wchar_t REG_PATH[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\rbxdrv";
    constexpr wchar_t SVC_NAME[] = L"rbxdrv";

    static bool SetReg(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD type, const void* data, DWORD size)
    {
        HKEY k = nullptr;
        if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
            return false;
        bool ok = RegSetValueExW(k, name, 0, type, (const BYTE*)data, size) == ERROR_SUCCESS;
        RegCloseKey(k);
        return ok;
    }

    static void DeleteReg(const wchar_t* subkey)
    {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey);
    }

    // Write the service registry key and call NtLoadDriver.
    // sysPath must be the absolute path to the .sys file.
    static bool Load(const std::wstring& sysPath)
    {
        // need SeLoadDriverPrivilege
        BOOLEAN prev = FALSE;
        RtlAdjustPrivilege(10, TRUE, FALSE, &prev); // 10 = SeLoadDriverPrivilege

        // build ImagePath value as NT path
        std::wstring ntPath = L"\\??\\" + sysPath;

        constexpr wchar_t sub[] = L"SYSTEM\\CurrentControlSet\\Services\\rbxdrv";

        DWORD type  = 1; // SERVICE_KERNEL_DRIVER
        DWORD start = 3; // SERVICE_DEMAND_START
        DWORD err   = 1; // SERVICE_ERROR_NORMAL

        SetReg(HKEY_LOCAL_MACHINE, sub, L"ImagePath",    REG_EXPAND_SZ, ntPath.c_str(),  (DWORD)((ntPath.size()+1)*2));
        SetReg(HKEY_LOCAL_MACHINE, sub, L"Type",         REG_DWORD,     &type,  4);
        SetReg(HKEY_LOCAL_MACHINE, sub, L"Start",        REG_DWORD,     &start, 4);
        SetReg(HKEY_LOCAL_MACHINE, sub, L"ErrorControl", REG_DWORD,     &err,   4);

        UNICODE_STRING us{};
        RtlInitUnicodeString(&us, REG_PATH);
        NTSTATUS st = NtLoadDriver(&us);

        if (st != 0 && st != 0xC0000010 /*already loaded*/)
        {
            DeleteReg(sub);
            wprintf(L"[!] NtLoadDriver failed: 0x%08X\n", st);
            return false;
        }

        wprintf(L"[+] Driver loaded\n");
        return true;
    }

    static void Unload()
    {
        BOOLEAN prev = FALSE;
        RtlAdjustPrivilege(10, TRUE, FALSE, &prev);

        UNICODE_STRING us{};
        RtlInitUnicodeString(&us, REG_PATH);
        NtUnloadDriver(&us);

        constexpr wchar_t sub[] = L"SYSTEM\\CurrentControlSet\\Services\\rbxdrv";
        DeleteReg(sub);
        wprintf(L"[+] Driver unloaded\n");
    }
}
