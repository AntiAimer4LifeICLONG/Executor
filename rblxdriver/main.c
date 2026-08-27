#include <ntifs.h>
#include <ntddk.h>
#include "../../shared/ioctls.h"

#define RBX_MAX_BYTES (16ULL * 1024 * 1024)
#define RBX_TAG       'rbxD'

#ifndef MEM_TARGETS_INVALID
#define MEM_TARGETS_INVALID 0x40000000
#endif

NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(HANDLE p, PVOID* b, PSIZE_T s, ULONG n, PULONG o);
NTSYSAPI NTSTATUS NTAPI ZwFreeVirtualMemory   (HANDLE p, PVOID* b, PSIZE_T s, ULONG f);
NTSYSAPI NTSTATUS NTAPI PsLookupThreadByThreadId(HANDLE Tid, PETHREAD* Thread);

typedef enum _KAPC_ENVIRONMENT {
    OriginalApcEnvironment,
    AttachedApcEnvironment,
    CurrentApcEnvironment,
    InsertApcEnvironment
} KAPC_ENVIRONMENT;

typedef VOID (NTAPI *PRBX_NORMAL_ROUTINE)(PVOID NormalContext, PVOID Sa, PVOID Sb);
typedef VOID (NTAPI *PRBX_KERNEL_ROUTINE)(PKAPC, PRBX_NORMAL_ROUTINE*, PVOID*, PVOID*, PVOID*);
typedef VOID (NTAPI *PRBX_RUNDOWN_ROUTINE)(PKAPC);

typedef VOID (NTAPI *pfnKeInitializeApc)(
    PKAPC, PKTHREAD, KAPC_ENVIRONMENT,
    PRBX_KERNEL_ROUTINE, PRBX_RUNDOWN_ROUTINE,
    PRBX_NORMAL_ROUTINE, KPROCESSOR_MODE, PVOID);

typedef BOOLEAN (NTAPI *pfnKeAlertThread)(PKTHREAD, KPROCESSOR_MODE);
typedef NTSTATUS(NTAPI *pfnPsAcqExitSync)(PEPROCESS);
typedef VOID    (NTAPI *pfnPsRelExitSync)(PEPROCESS);

static pfnKeInitializeApc g_KeInitializeApc = NULL;
static pfnKeAlertThread   g_KeAlertThread   = NULL;
static pfnPsAcqExitSync   g_PsAcqExitSync   = NULL;
static pfnPsRelExitSync   g_PsRelExitSync   = NULL;

NTKERNELAPI BOOLEAN KeInsertQueueApc(PKAPC Apc, PVOID Sa, PVOID Sb, KPRIORITY Inc);

typedef struct { PVOID VirtualAddress; SIZE_T NumberOfBytes; } CFG_MEM_RANGE;
typedef struct { ULONG_PTR Offset; ULONG_PTR Flags; }          CFG_TARGET;
typedef NTSTATUS (*pfnSetInfoVM)(HANDLE, ULONG, ULONG_PTR, CFG_MEM_RANGE*, CFG_TARGET*, ULONG);
static pfnSetInfoVM g_SetInfoVM = NULL;

PDEVICE_OBJECT g_DevObj = NULL;
UNICODE_STRING g_Name, g_Sym;
WCHAR          g_BufD[64], g_BufV[64];

void     Unload  (PDRIVER_OBJECT d);
NTSTATUS Dispatch(PDEVICE_OBJECT d, PIRP i);
NTSTATUS Control (PDEVICE_OBJECT d, PIRP i);
NTKERNELAPI NTSTATUS IoCreateDriver(PUNICODE_STRING n, PDRIVER_INITIALIZE i);
NTKERNELAPI PVOID NTAPI PsGetProcessPeb(PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS f, PVOID fa, PEPROCESS t, PVOID ta,
                                            SIZE_T s, KPROCESSOR_MODE m, PSIZE_T bs);

static BOOLEAN Resolve(void) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"ZwSetInformationVirtualMemory");
    g_SetInfoVM = (pfnSetInfoVM)MmGetSystemRoutineAddress(&name);

    RtlInitUnicodeString(&name, L"KeInitializeApc");
    g_KeInitializeApc = (pfnKeInitializeApc)MmGetSystemRoutineAddress(&name);

    RtlInitUnicodeString(&name, L"KeAlertThread");
    g_KeAlertThread = (pfnKeAlertThread)MmGetSystemRoutineAddress(&name);

    RtlInitUnicodeString(&name, L"PsAcquireProcessExitSynchronization");
    g_PsAcqExitSync = (pfnPsAcqExitSync)MmGetSystemRoutineAddress(&name);

    RtlInitUnicodeString(&name, L"PsReleaseProcessExitSynchronization");
    g_PsRelExitSync = (pfnPsRelExitSync)MmGetSystemRoutineAddress(&name);
    return TRUE;
}

static BOOLEAN IsUserRange(PVOID p, SIZE_T sz) {
    if (!p)                  return FALSE;
    if (sz == 0)             return FALSE;
    if (sz > RBX_MAX_BYTES)  return FALSE;
    ULONG_PTR base = (ULONG_PTR)p;
    ULONG_PTR last = base + sz - 1;
    if (last < base)         return FALSE;
    ULONG_PTR maxUser = (ULONG_PTR)MmHighestUserAddress;
    if (base > maxUser)      return FALSE;
    if (last > maxUser)      return FALSE;
    return TRUE;
}

static BOOLEAN IsUserPtr(PVOID p) {
    if (!p) return FALSE;
    return ((ULONG_PTR)p <= (ULONG_PTR)MmHighestUserAddress);
}

static BOOLEAN IsSafeProtect(ULONG p) {
    static const ULONG kAllowed =
        PAGE_NOACCESS | PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
        PAGE_EXECUTE  | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
        PAGE_EXECUTE_WRITECOPY | PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
    if (p == 0) return FALSE;
    if (p & ~kAllowed) return FALSE;
    ULONG access = p & ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    switch (access) {
        case PAGE_NOACCESS:
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            break;
        default:
            return FALSE;
    }
    if ((p & PAGE_GUARD) && access == PAGE_NOACCESS) return FALSE;
    if ((p & PAGE_NOCACHE) && access == PAGE_NOACCESS) return FALSE;
    if ((p & PAGE_WRITECOMBINE) && access == PAGE_NOACCESS) return FALSE;
    return TRUE;
}

static NTSTATUS AcquireProc(HANDLE pid, PEPROCESS* outProc) {
    if (!outProc) return STATUS_INVALID_PARAMETER;
    *outProc = NULL;
    if (pid == 0 || pid == (HANDLE)4) return STATUS_INVALID_PARAMETER;
    PEPROCESS proc = NULL;
    NTSTATUS s = PsLookupProcessByProcessId(pid, &proc);
    if (!NT_SUCCESS(s)) return s;
    if (!proc) return STATUS_NOT_FOUND;
    if (proc == PsInitialSystemProcess) {
        ObDereferenceObject(proc);
        return STATUS_ACCESS_DENIED;
    }
    if (proc == PsGetCurrentProcess()) {
        ObDereferenceObject(proc);
        return STATUS_ACCESS_DENIED;
    }
    if (g_PsAcqExitSync && g_PsRelExitSync) {
        s = g_PsAcqExitSync(proc);
        if (!NT_SUCCESS(s)) { ObDereferenceObject(proc); return s; }
    }
    *outProc = proc;
    return STATUS_SUCCESS;
}

static VOID ReleaseProc(PEPROCESS proc) {
    if (!proc) return;
    if (g_PsAcqExitSync && g_PsRelExitSync) g_PsRelExitSync(proc);
    ObDereferenceObject(proc);
}

NTSTATUS Init(PDRIVER_OBJECT d, PUNICODE_STRING r) {
    UNREFERENCED_PARAMETER(r);
    Resolve();

    LARGE_INTEGER tick; KeQueryTickCount(&tick);
    const WCHAR prefix[] = L"\\Device\\rbxdrv_";
    RtlCopyMemory(g_BufV, prefix, sizeof(prefix) - sizeof(WCHAR));
    ULONG val = tick.LowPart;
    for (int i = 0; i < 8; i++) {
        ULONG nibble = (val >> (28 - i * 4)) & 0xF;
        g_BufV[15 + i] = (WCHAR)(nibble < 10 ? L'0' + nibble : L'A' + (nibble - 10));
    }
    g_BufV[23] = L'\0';

    RtlInitUnicodeString(&g_Name, g_BufV);
    RtlInitUnicodeString(&g_Sym,  L"\\DosDevices\\rbxdrv");
    IoDeleteSymbolicLink(&g_Sym);

    NTSTATUS status = IoCreateDevice(d, 0, &g_Name, RBX_DEVICE_TYPE, 0, FALSE, &g_DevObj);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&g_Sym, &g_Name);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(g_DevObj); g_DevObj = NULL; return status; }

    d->MajorFunction[IRP_MJ_CREATE]         = Dispatch;
    d->MajorFunction[IRP_MJ_CLOSE]          = Dispatch;
    d->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Control;
    d->DriverUnload = Unload;

    g_DevObj->Flags |=  DO_BUFFERED_IO;
    g_DevObj->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT d, PUNICODE_STRING r) {
    UNREFERENCED_PARAMETER(d); UNREFERENCED_PARAMETER(r);

    LARGE_INTEGER tick; KeQueryTickCount(&tick);
    const WCHAR prefix[] = L"\\Driver\\rbxdrv_";
    RtlCopyMemory(g_BufD, prefix, sizeof(prefix) - sizeof(WCHAR));
    ULONG val = tick.LowPart ^ 0xDEADBEEF;
    for (int i = 0; i < 8; i++) {
        ULONG nibble = (val >> (28 - i * 4)) & 0xF;
        g_BufD[15 + i] = (WCHAR)(nibble < 10 ? L'0' + nibble : L'A' + (nibble - 10));
    }
    g_BufD[23] = L'\0';

    UNICODE_STRING dn;
    RtlInitUnicodeString(&dn, g_BufD);
    return IoCreateDriver(&dn, &Init);
}

void Unload(PDRIVER_OBJECT d) {
    UNREFERENCED_PARAMETER(d);
    IoDeleteSymbolicLink(&g_Sym);
    if (g_DevObj) { IoDeleteDevice(g_DevObj); g_DevObj = NULL; }
}

NTSTATUS Dispatch(PDEVICE_OBJECT d, PIRP i) {
    UNREFERENCED_PARAMETER(d);
    if (!i) return STATUS_INVALID_PARAMETER;
    i->IoStatus.Status      = STATUS_SUCCESS;
    i->IoStatus.Information = 0;
    IoCompleteRequest(i, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS ValidateBuf(PVOID buf, SIZE_T sz) {
    if (!buf)               return STATUS_INVALID_PARAMETER;
    if (sz == 0)            return STATUS_INVALID_PARAMETER;
    if (sz > RBX_MAX_BYTES) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

NTSTATUS AllocMem(PALLOCATE_MEMORY_REQ req) {
    if (!req)                                        return STATUS_INVALID_PARAMETER;
    if (req->Size == 0 || req->Size > RBX_MAX_BYTES) return STATUS_INVALID_PARAMETER;
    if (!IsSafeProtect(req->Protect))                return STATUS_INVALID_PAGE_PROTECTION;

    PEPROCESS proc = NULL;
    NTSTATUS status = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(status)) return status;

    ULONG allocType = MEM_COMMIT | MEM_RESERVE;
    if (req->Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
        allocType |= MEM_TARGETS_INVALID;

    KAPC_STATE apc; BOOLEAN att = FALSE;
    PVOID base = NULL; SIZE_T outSize = 0;
    __try {
        KeStackAttachProcess(proc, &apc); att = TRUE;
        SIZE_T zero = 0; SIZE_T size = req->Size;
        status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &base, zero, &size,
                                         allocType, req->Protect);
        if (NT_SUCCESS(status)) {
            if (!IsUserPtr(base)) {
                SIZE_T relSize = 0;
                ZwFreeVirtualMemory(ZwCurrentProcess(), &base, &relSize, MEM_RELEASE);
                base = NULL;
                status = STATUS_INVALID_ADDRESS;
            } else {
                outSize = size;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); base = NULL; }
    if (att) KeUnstackDetachProcess(&apc);

    if (NT_SUCCESS(status)) { req->RemoteBase = base; req->Size = outSize; }
    ReleaseProc(proc);
    return status;
}

NTSTATUS ReadMem(PREAD_MEMORY_REQ req) {
    if (!req) return STATUS_INVALID_PARAMETER;
    NTSTATUS s = ValidateBuf(req->Buffer, req->Size);
    if (!NT_SUCCESS(s)) return s;
    if (!IsUserRange(req->Buffer,     req->Size)) return STATUS_INVALID_USER_BUFFER;
    if (!IsUserRange(req->RemoteBase, req->Size)) return STATUS_INVALID_ADDRESS;

    PEPROCESS proc = NULL;
    s = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(s)) return s;

    PVOID buf = ExAllocatePoolWithTag(NonPagedPoolNx, req->Size, RBX_TAG);
    if (!buf) { ReleaseProc(proc); return STATUS_INSUFFICIENT_RESOURCES; }

    SIZE_T cop = 0;
    __try {
        s = MmCopyVirtualMemory(proc, req->RemoteBase, PsGetCurrentProcess(), buf,
                                req->Size, KernelMode, &cop);
    } __except (EXCEPTION_EXECUTE_HANDLER) { s = GetExceptionCode(); }

    if (NT_SUCCESS(s)) {
        __try {
            ProbeForWrite(req->Buffer, req->Size, 1);
            RtlCopyMemory(req->Buffer, buf, req->Size);
        } __except (EXCEPTION_EXECUTE_HANDLER) { s = GetExceptionCode(); }
    }

    ExFreePoolWithTag(buf, RBX_TAG);
    ReleaseProc(proc);
    return s;
}

NTSTATUS WriteMem(PWRITE_MEMORY_REQ req) {
    if (!req) return STATUS_INVALID_PARAMETER;
    NTSTATUS s = ValidateBuf(req->Buffer, req->Size);
    if (!NT_SUCCESS(s)) return s;
    if (req->Size > RBX_MAX_BYTES)                return STATUS_INVALID_PARAMETER;
    if (!IsUserRange(req->Buffer,     req->Size)) return STATUS_INVALID_USER_BUFFER;
    if (!IsUserRange(req->RemoteBase, req->Size)) return STATUS_INVALID_ADDRESS;

    PEPROCESS proc = NULL;
    s = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(s)) return s;

    PVOID buf = ExAllocatePoolWithTag(NonPagedPoolNx, req->Size, RBX_TAG);
    if (!buf) { ReleaseProc(proc); return STATUS_INSUFFICIENT_RESOURCES; }

    __try {
        ProbeForRead(req->Buffer, req->Size, 1);
        RtlCopyMemory(buf, req->Buffer, req->Size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(buf, RBX_TAG);
        ReleaseProc(proc);
        return GetExceptionCode();
    }

    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);

    PMDL    mdl    = NULL;
    PVOID   mapped = NULL;
    BOOLEAN locked = FALSE;
    s = STATUS_INSUFFICIENT_RESOURCES;

    mdl = IoAllocateMdl(req->RemoteBase, (ULONG)req->Size, FALSE, FALSE, NULL);
    if (mdl) {
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
            locked = TRUE;
        } __except (EXCEPTION_EXECUTE_HANDLER) { s = GetExceptionCode(); }

        if (locked) {
            mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL,
                                                  FALSE, NormalPagePriority);
            if (mapped) {
                s = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
                if (NT_SUCCESS(s)) {
                    __try {
                        RtlCopyMemory(mapped, buf, req->Size);
                        s = STATUS_SUCCESS;
                    } __except (EXCEPTION_EXECUTE_HANDLER) { s = GetExceptionCode(); }
                }
                MmUnmapLockedPages(mapped, mdl);
            }
            MmUnlockPages(mdl);
        }
        IoFreeMdl(mdl);
    }

    KeUnstackDetachProcess(&apc);
    ExFreePoolWithTag(buf, RBX_TAG);
    ReleaseProc(proc);
    return s;
}

NTSTATUS ProtMem(PPROTECT_MEMORY_REQ req) {
    if (!req)                                        return STATUS_INVALID_PARAMETER;
    if (req->Size == 0 || req->Size > RBX_MAX_BYTES) return STATUS_INVALID_PARAMETER;
    if (!IsUserRange(req->RemoteBase, req->Size))    return STATUS_INVALID_ADDRESS;
    if (!IsSafeProtect(req->NewProtect))             return STATUS_INVALID_PAGE_PROTECTION;

    PEPROCESS proc = NULL;
    NTSTATUS status = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(status)) return status;

    KAPC_STATE apc; BOOLEAN att = FALSE;
    ULONG old = 0;
    __try {
        KeStackAttachProcess(proc, &apc); att = TRUE;
        PVOID base = req->RemoteBase; SIZE_T sz = req->Size;
        status = ZwProtectVirtualMemory(ZwCurrentProcess(), &base, &sz, req->NewProtect, &old);
    } __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); }
    if (att) KeUnstackDetachProcess(&apc);

    if (NT_SUCCESS(status)) req->OldProtect = old;
    ReleaseProc(proc);
    return status;
}

NTSTATUS FreeMem(PFREE_MEMORY_REQ req) {
    if (!req)             return STATUS_INVALID_PARAMETER;
    if (!IsUserPtr(req->RemoteBase)) return STATUS_INVALID_ADDRESS;
    if (req->Size > RBX_MAX_BYTES)   return STATUS_INVALID_PARAMETER;

    PEPROCESS proc = NULL;
    NTSTATUS status = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(status)) return status;

    KAPC_STATE apc; BOOLEAN att = FALSE;
    __try {
        KeStackAttachProcess(proc, &apc); att = TRUE;
        PVOID base = req->RemoteBase; SIZE_T sz = req->Size;
        status = ZwFreeVirtualMemory(ZwCurrentProcess(), &base, &sz, MEM_RELEASE);
    } __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); }
    if (att) KeUnstackDetachProcess(&apc);

    ReleaseProc(proc);
    return status;
}

NTSTATUS SetCfgTarget(PSET_CFG_TARGET_REQ req) {
    if (!req)                                            return STATUS_INVALID_PARAMETER;
    if (!g_SetInfoVM)                                    return STATUS_NOT_FOUND;
    if (!IsUserRange(req->RemoteBase, req->RangeSize))   return STATUS_INVALID_ADDRESS;
    if (req->Offset >= req->RangeSize)                   return STATUS_INVALID_PARAMETER;

    PEPROCESS proc = NULL;
    NTSTATUS status = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(status)) return status;

    HANDLE hProc = NULL;
    status = ObOpenObjectByPointer(proc, OBJ_KERNEL_HANDLE, NULL,
                                   PROCESS_ALL_ACCESS, *PsProcessType,
                                   KernelMode, &hProc);
    if (!NT_SUCCESS(status) || !hProc) { ReleaseProc(proc); return status; }

    __try {
        CFG_MEM_RANGE range = { req->RemoteBase, req->RangeSize };
        CFG_TARGET    info  = { req->Offset,     0x1 };
        status = g_SetInfoVM(hProc, 6, 1, &range, &info, sizeof(info));
    } __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); }

    ZwClose(hProc);
    ReleaseProc(proc);
    return status;
}

static VOID NTAPI RbxApcKernelRoutine(PKAPC Apc,
                                      PRBX_NORMAL_ROUTINE* NormalRoutine,
                                      PVOID* NormalContext,
                                      PVOID* Sa, PVOID* Sb)
{
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(Sa);
    UNREFERENCED_PARAMETER(Sb);
    ExFreePoolWithTag(Apc, RBX_TAG);
}

static VOID NTAPI RbxApcRundownRoutine(PKAPC Apc) {
    ExFreePoolWithTag(Apc, RBX_TAG);
}

NTSTATUS InvokeRemote(PINVOKE_REMOTE_REQ req) {
    if (!req)                              return STATUS_INVALID_PARAMETER;
    if (!IsUserPtr(req->StartRoutine))     return STATUS_INVALID_ADDRESS;
    if (req->Argument && !IsUserPtr(req->Argument)) return STATUS_INVALID_PARAMETER;
    if (!req->TargetTid)                   return STATUS_INVALID_PARAMETER;
    if (req->TargetTid == (HANDLE)4 || req->TargetTid == 0) return STATUS_INVALID_PARAMETER;
    if (!g_KeInitializeApc)                return STATUS_NOT_FOUND;

    PETHREAD thread = NULL;
    NTSTATUS s = PsLookupThreadByThreadId(req->TargetTid, &thread);
    if (!NT_SUCCESS(s)) return s;
    if (!thread) return STATUS_NOT_FOUND;

    if (PsIsSystemThread(thread)) {
        ObDereferenceObject(thread);
        return STATUS_ACCESS_DENIED;
    }

    PEPROCESS owner = IoThreadToProcess(thread);
    if (!owner || PsGetProcessId(owner) != req->TargetPid) {
        ObDereferenceObject(thread);
        return STATUS_INVALID_PARAMETER;
    }
    if (owner == PsInitialSystemProcess) {
        ObDereferenceObject(thread);
        return STATUS_ACCESS_DENIED;
    }

    PKAPC apc = (PKAPC)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(KAPC), RBX_TAG);
    if (!apc) { ObDereferenceObject(thread); return STATUS_INSUFFICIENT_RESOURCES; }

    __try {
        g_KeInitializeApc(apc, (PKTHREAD)thread, OriginalApcEnvironment,
                          RbxApcKernelRoutine, RbxApcRundownRoutine,
                          (PRBX_NORMAL_ROUTINE)req->StartRoutine,
                          UserMode, req->Argument);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(apc, RBX_TAG);
        ObDereferenceObject(thread);
        return GetExceptionCode();
    }

    BOOLEAN inserted = FALSE;
    __try {
        inserted = KeInsertQueueApc(apc, NULL, NULL, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ExFreePoolWithTag(apc, RBX_TAG);
        ObDereferenceObject(thread);
        return GetExceptionCode();
    }

    if (!inserted) {
        ExFreePoolWithTag(apc, RBX_TAG);
        ObDereferenceObject(thread);
        return STATUS_UNSUCCESSFUL;
    }

    if (g_KeAlertThread) {
        __try { g_KeAlertThread((PKTHREAD)thread, UserMode); }
        __except (EXCEPTION_EXECUTE_HANDLER) { /* alert is best-effort */ }
    }

    ObDereferenceObject(thread);
    return STATUS_SUCCESS;
}

NTSTATUS GetPeb(PGET_PEB_REQ req) {
    if (!req) return STATUS_INVALID_PARAMETER;
    PEPROCESS proc = NULL;
    NTSTATUS s = AcquireProc(req->TargetPid, &proc);
    if (!NT_SUCCESS(s)) return s;

    PVOID peb = NULL;
    __try { peb = PsGetProcessPeb(proc); }
    __except (EXCEPTION_EXECUTE_HANDLER) { s = GetExceptionCode(); }

    if (NT_SUCCESS(s)) {
        if (!IsUserPtr(peb)) s = STATUS_NOT_FOUND;
        else                 req->PebAddress = peb;
    }
    ReleaseProc(proc);
    return NT_SUCCESS(s) ? (peb ? STATUS_SUCCESS : STATUS_NOT_FOUND) : s;
}

NTSTATUS UnloadSelf(void) {
    IoDeleteSymbolicLink(&g_Sym);
    return STATUS_SUCCESS;
}

NTSTATUS Control(PDEVICE_OBJECT d, PIRP i) {
    UNREFERENCED_PARAMETER(d);
    NTSTATUS s = STATUS_INVALID_DEVICE_REQUEST;

    if (!i) return STATUS_INVALID_PARAMETER;

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        i->IoStatus.Status      = STATUS_INVALID_LEVEL;
        i->IoStatus.Information = 0;
        IoCompleteRequest(i, IO_NO_INCREMENT);
        return STATUS_INVALID_LEVEL;
    }

    __try {
        PIO_STACK_LOCATION st = IoGetCurrentIrpStackLocation(i);
        if (!st) {
            i->IoStatus.Status      = s;
            i->IoStatus.Information = 0;
            IoCompleteRequest(i, IO_NO_INCREMENT);
            return s;
        }

        ULONG code  = st->Parameters.DeviceIoControl.IoControlCode;
        ULONG inLen = st->Parameters.DeviceIoControl.InputBufferLength;
        PVOID buf   = i->AssociatedIrp.SystemBuffer;

        if (code == IOCTL_UNLOAD_SELF) { s = UnloadSelf(); goto done; }
        if (!buf) { s = STATUS_INVALID_PARAMETER; goto done; }

        switch (code) {
            case IOCTL_ALLOCATE_MEMORY:
                if (inLen < sizeof(ALLOCATE_MEMORY_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = AllocMem((PALLOCATE_MEMORY_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(ALLOCATE_MEMORY_REQ);
                break;

            case IOCTL_WRITE_MEMORY:
                if (inLen < sizeof(WRITE_MEMORY_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = WriteMem((PWRITE_MEMORY_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(WRITE_MEMORY_REQ);
                break;

            case IOCTL_READ_MEMORY:
                if (inLen < sizeof(READ_MEMORY_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = ReadMem((PREAD_MEMORY_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(READ_MEMORY_REQ);
                break;

            case IOCTL_PROTECT_MEMORY:
                if (inLen < sizeof(PROTECT_MEMORY_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = ProtMem((PPROTECT_MEMORY_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(PROTECT_MEMORY_REQ);
                break;

            case IOCTL_FREE_MEMORY:
                if (inLen < sizeof(FREE_MEMORY_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = FreeMem((PFREE_MEMORY_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(FREE_MEMORY_REQ);
                break;

            case IOCTL_CFG_SET_TARGET:
                if (inLen < sizeof(SET_CFG_TARGET_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = SetCfgTarget((PSET_CFG_TARGET_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(SET_CFG_TARGET_REQ);
                break;

            case IOCTL_GET_PEB:
                if (inLen < sizeof(GET_PEB_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = GetPeb((PGET_PEB_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(GET_PEB_REQ);
                break;

            case IOCTL_INVOKE_REMOTE:
                if (inLen < sizeof(INVOKE_REMOTE_REQ)) { s = STATUS_INFO_LENGTH_MISMATCH; break; }
                s = InvokeRemote((PINVOKE_REMOTE_REQ)buf);
                if (NT_SUCCESS(s)) i->IoStatus.Information = sizeof(INVOKE_REMOTE_REQ);
                break;

            default:
                s = STATUS_INVALID_DEVICE_REQUEST;
                break;
        }

    done:
        ;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        s = GetExceptionCode();
        if (i) i->IoStatus.Information = 0;
    }

    if (i) {
        i->IoStatus.Status = s;
        IoCompleteRequest(i, IO_NO_INCREMENT);
    }
    return s;
}
