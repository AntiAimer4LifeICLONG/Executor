#include "service.hpp"
#include <Windows.h>
#include <string>
#include <iostream>

#include "utils.hpp"
#include "nt.hpp"

NTSTATUS svc::Install(const std::wstring& drv_path, const std::wstring& svc_name) {
    const static DWORD KernelType = 1;
    const std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\" + svc_name;
    const std::wstring img_path = L"\\??\\" + drv_path;

    HKEY hk;
    LSTATUS st = RegCreateKeyW(HKEY_LOCAL_MACHINE, key_path.c_str(), &hk);
    if (st != ERROR_SUCCESS) {
        vLog("[-] RegCreateKey failed" << std::endl);
        return STATUS_REGISTRY_IO_FAILED;
    }

    st = RegSetKeyValueW(hk, NULL, L"ImagePath", REG_EXPAND_SZ, img_path.c_str(), (DWORD)(img_path.size() * sizeof(wchar_t)));
    if (st != ERROR_SUCCESS) {
        RegCloseKey(hk);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        vLog("[-] RegSetKeyValue ImagePath failed" << std::endl);
        return STATUS_REGISTRY_IO_FAILED;
    }

    st = RegSetKeyValueW(hk, NULL, L"Type", REG_DWORD, &KernelType, sizeof(DWORD));
    if (st != ERROR_SUCCESS) {
        RegCloseKey(hk);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        vLog("[-] RegSetKeyValue Type failed" << std::endl);
        return STATUS_REGISTRY_IO_FAILED;
    }

    RegCloseKey(hk);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == NULL) {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        return STATUS_UNSUCCESSFUL;
    }

    ULONG SE_LOAD_DRIVER_PRIVILEGE = 10UL;
    BOOLEAN prev;
    NTSTATUS ns = nt::RtlAdjustPrivilege(SE_LOAD_DRIVER_PRIVILEGE, TRUE, FALSE, &prev);
    if (!NT_SUCCESS(ns)) {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        vLog("Fatal: SE_LOAD_DRIVER_PRIVILEGE denied. Run as administrator." << std::endl);
        return ns;
    }

    std::wstring reg_path = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + svc_name;
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, reg_path.c_str());

    ns = nt::NtLoadDriver(&us);

    vLog("[+] NtLoadDriver 0x" << std::hex << ns << std::endl);

    if (ns == STATUS_IMAGE_CERT_REVOKED) {
        vLog("[-] Vulnerable driver blocklist active. Disable via:" << std::endl);
        vLog("[-] HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config -> VulnerableDriverBlocklistEnable = 0" << std::endl);
    } else if (ns == STATUS_ACCESS_DENIED || ns == STATUS_INSUFFICIENT_RESOURCES) {
        vLog("[-] Access denied or insufficient resources (0x" << std::hex << ns << ")" << std::endl);
    }

    if (!NT_SUCCESS(ns)) {
        st = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        if (st != ERROR_SUCCESS)
            vLog("[-] RegDeleteTree failed after NtLoadDriver failure" << std::endl);
    }

    return ns;
}

NTSTATUS svc::Remove(const std::wstring& svc_name) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == NULL)
        return STATUS_UNSUCCESSFUL;

    std::wstring reg_path = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + svc_name;
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, reg_path.c_str());

    HKEY hk;
    std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\" + svc_name;
    LSTATUS st = RegOpenKeyW(HKEY_LOCAL_MACHINE, key_path.c_str(), &hk);
    if (st != ERROR_SUCCESS) {
        if (st == ERROR_FILE_NOT_FOUND)
            return STATUS_SUCCESS;
        return STATUS_REGISTRY_IO_FAILED;
    }
    RegCloseKey(hk);

    NTSTATUS ns = nt::NtUnloadDriver(&us);
    vLog("[+] NtUnloadDriver 0x" << std::hex << ns << std::endl);
    if (ns != ERROR_SUCCESS) {
        vLog("[-] Driver unload failed" << std::endl);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
        return ns;
    }

    st = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_path.c_str());
    if (st != ERROR_SUCCESS)
        return STATUS_REGISTRY_IO_FAILED;
    return ns;
}
