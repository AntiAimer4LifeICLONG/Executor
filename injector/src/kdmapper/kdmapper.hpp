#pragma once

#include <Windows.h>

namespace drvm
{
    enum class AllocMode {
        Pool,
        Pages
    };

    typedef bool (*DeployCallback)(ULONG64* p1, ULONG64* p2, ULONG64 allocPtr, ULONG64 allocSz);

    ULONG64 Deploy(BYTE* data, ULONG64 p1 = 0, ULONG64 p2 = 0, bool free = false,
                   bool destroyHdr = true, AllocMode mode = AllocMode::Pool,
                   bool passAllocPtr = false, DeployCallback cb = nullptr, NTSTATUS* code = nullptr);
}
