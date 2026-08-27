#pragma once
#include "../kdmapper/intel_driver.hpp"
#include "../kdmapper/kdmapper.hpp"
#include "../kdmapper/utils.hpp"
#include "../../../shared/ioctls.h"
#include <string>
#include <vector>

namespace kmap {

static bool DriverAlreadyLoaded() {
    HANDLE h = CreateFileW(L"\\\\.\\rbxdrv", 0, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return true; }
    return false;
}

static bool UnloadOld() {
    HANDLE h = CreateFileW(L"\\\\.\\rbxdrv", 0xC0000000, 3, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return true;

    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_UNLOAD_SELF, nullptr, 0, nullptr, 0, &br, nullptr);
    CloseHandle(h);
    if (!ok) return false;

    for (int i = 0; i < 50; i++) {
        HANDLE check = CreateFileW(L"\\\\.\\rbxdrv", 0, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (check == INVALID_HANDLE_VALUE) return true;
        CloseHandle(check);
        Sleep(20);
    }
    return false;
}

static bool Map(const std::wstring& sysPath, const std::wstring&) {
    if (DriverAlreadyLoaded()) {
        if (!UnloadOld()) return false;
    }

    if (!NT_SUCCESS(intel_driver::Load())) return false;

    std::vector<uint8_t> raw;
    if (!kdmUtils::ReadFileToMemory(sysPath, &raw)) {
        intel_driver::Unload();
        return false;
    }

    NTSTATUS exitCode = 0;
    ULONG64 result = kdmapper::MapDriver(
        raw.data(),
        0, 0,
        false,
        true,
        kdmapper::AllocationMode::AllocatePool,
        false,
        nullptr,
        &exitCode
    );

    intel_driver::Unload();
    if (!result) return false;
    return NT_SUCCESS(exitCode);
}

}
