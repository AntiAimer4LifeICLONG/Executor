#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#define _OXDEV 0x8000
#define _OXOP(x) CTL_CODE(_OXDEV,(x),METHOD_BUFFERED,FILE_ANY_ACCESS)

enum : unsigned long {
    IOCTL_ALLOCATE_MEMORY = _OXOP(0x800),
    IOCTL_WRITE_MEMORY    = _OXOP(0x801),
    IOCTL_READ_MEMORY     = _OXOP(0x802),
    IOCTL_PROTECT_MEMORY  = _OXOP(0x803),
    IOCTL_FREE_MEMORY     = _OXOP(0x804),
    IOCTL_CFG_SET_TARGET  = _OXOP(0x805),
    IOCTL_GET_PEB         = _OXOP(0x806),
    IOCTL_INVOKE_REMOTE   = _OXOP(0x807),
    IOCTL_UNLOAD_SELF     = _OXOP(0x808),
};

#define VX_DEVICE_TYPE _OXDEV

#pragma pack(push,8)
struct ALLOC_REQ { HANDLE TargetPid; SIZE_T Size; ULONG Protect; PVOID RemoteBase; };
struct WRITE_REQ { HANDLE TargetPid; PVOID RemoteBase; PVOID Buffer; SIZE_T Size; };
struct READ_REQ  { HANDLE TargetPid; PVOID RemoteBase; PVOID Buffer; SIZE_T Size; };
struct PROT_REQ  { HANDLE TargetPid; PVOID RemoteBase; SIZE_T Size; ULONG NewProtect; ULONG OldProtect; };
struct FREE_REQ  { HANDLE TargetPid; PVOID RemoteBase; SIZE_T Size; };
struct CFG_REQ   { HANDLE TargetPid; PVOID RemoteBase; SIZE_T RangeSize; ULONG_PTR Offset; };
struct PEB_REQ   { HANDLE TargetPid; PVOID PebAddress; };
struct APC_REQ   { HANDLE TargetPid; HANDLE TargetTid; PVOID StartRoutine; PVOID Argument; };
#pragma pack(pop)

typedef ALLOC_REQ *PALLOC_REQ;
typedef WRITE_REQ *PWRITE_REQ;
typedef READ_REQ  *PREAD_REQ;
typedef PROT_REQ  *PPROT_REQ;
typedef FREE_REQ  *PFREE_REQ;
typedef CFG_REQ   *PCFG_REQ;
typedef PEB_REQ   *PPEB_REQ;
typedef APC_REQ   *PAPC_REQ;
