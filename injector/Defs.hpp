#pragma once
#include <Windows.h>

using fHbk       = uintptr_t (__fastcall*)(uintptr_t, double, uintptr_t);
using fLdr       = HMODULE   (__stdcall*)(LPCSTR);
using fLdrEx     = HMODULE   (__stdcall*)(LPCSTR, HANDLE, DWORD);
using fGetErr    = DWORD     (__stdcall*)();
using fCT        = HANDLE    (__stdcall*)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
using fCH        = BOOL      (__stdcall*)(HANDLE);
using fSetDllDir = BOOL      (__stdcall*)(LPCSTR);

#define SH(f, v) Write<decltype(Shared::f)>(g_Shared + offsetof(Shared, f), v)

enum class State : DWORD { Idle, Inject, Wait, Done, Fail };

struct Shared {
    fHbk       OrgHbk;
    fLdr       Ldr;
    fLdrEx     LdrEx;
    fGetErr    GetErr;
    fCT        CT;
    fCH        CH;
    fSetDllDir SetDllDir;
    uintptr_t  PathVA;
    uintptr_t  DirVA;
    uintptr_t  HbkJ;
    uintptr_t  OVab;
    uintptr_t  Mod;
    DWORD      LastErr;
    State      Status;
    DWORD      DebugStep;
};
