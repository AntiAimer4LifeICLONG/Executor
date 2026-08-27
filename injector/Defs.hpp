#pragma once
#include <Windows.h>

using fHb    = void(__fastcall*)(void*,void*);
using fLoad  = HMODULE(__stdcall*)(LPCSTR);
using fLoadX = HMODULE(__stdcall*)(LPCSTR,HANDLE,DWORD);
using fErr   = DWORD(__stdcall*)();
using fThrC  = HANDLE(__stdcall*)(LPSECURITY_ATTRIBUTES,SIZE_T,LPTHREAD_START_ROUTINE,LPVOID,DWORD,LPDWORD);
using fThrK  = BOOL(__stdcall*)(HANDLE);
using fSetD  = BOOL(__stdcall*)(LPCSTR);

enum class St : DWORD { Idle, Boot, Pend, Done, Fail };

struct Env {
    fHb    HbFn;
    fLoad  Ld;
    fLoadX LdX;
    fErr   Err;
    fThrC  ThrC;
    fThrK  ThrK;
    fSetD  SetD;
    uintptr_t ModPath;
    uintptr_t DirPath;
    uintptr_t HbSlot;
    uintptr_t SavedVt;
    uintptr_t LoadedAt;
    DWORD  LastErr;
    St     Phase;
    DWORD  Seq;
};
