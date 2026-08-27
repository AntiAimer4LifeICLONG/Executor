#include <ntifs.h>
#include <ntddk.h>
#include "../../shared/ioctls.h"

#define MX_TRANSFER (16ULL*1024*1024)
#define MX_TAG 'nGxO'
#ifndef MEM_TARGETS_INVALID
#define MEM_TARGETS_INVALID 0x40000000
#endif

NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(HANDLE,PVOID*,PSIZE_T,ULONG,PULONG);
NTSYSAPI NTSTATUS NTAPI ZwFreeVirtualMemory(HANDLE,PVOID*,PSIZE_T,ULONG);
NTSYSAPI NTSTATUS NTAPI PsLookupThreadByThreadId(HANDLE,PETHREAD*);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(PEPROCESS,PVOID,PEPROCESS,PVOID,SIZE_T,KPROCESSOR_MODE,PSIZE_T);
NTKERNELAPI BOOLEAN KeInsertQueueApc(PKAPC,PVOID,PVOID,KPRIORITY);
NTKERNELAPI NTSTATUS IoCreateDriver(PUNICODE_STRING,PDRIVER_INITIALIZE);
NTKERNELAPI PVOID NTAPI PsGetProcessPeb(PEPROCESS);

typedef enum { Orig=0,Att,Cur,Ins } KAPC_ENV;
typedef VOID(NTAPI*NR_t)(PVOID,PVOID,PVOID);
typedef VOID(NTAPI*KR_t)(PKAPC,NR_t*,PVOID*,PVOID*,PVOID*);
typedef VOID(NTAPI*RD_t)(PKAPC);
typedef VOID(NTAPI*fKIA)(PKAPC,PKTHREAD,KAPC_ENV,KR_t,RD_t,NR_t,KPROCESSOR_MODE,PVOID);
typedef BOOLEAN(NTAPI*fKAT)(PKTHREAD,KPROCESSOR_MODE);
typedef NTSTATUS(NTAPI*fPAE)(PEPROCESS);
typedef VOID(NTAPI*fPRE)(PEPROCESS);
typedef struct{PVOID va;SIZE_T nb;}VMRNG;
typedef struct{ULONG_PTR off;ULONG_PTR fl;}VMTGT;
typedef NTSTATUS(*fSIV)(HANDLE,ULONG,ULONG_PTR,VMRNG*,VMTGT*,ULONG);

static fKIA  g_kia; static fKAT g_kat;
static fPAE  g_pae; static fPRE g_pre;
static fSIV  g_siv;

static PDEVICE_OBJECT g_dv;
static UNICODE_STRING g_dn, g_sl;
static WCHAR g_db[64], g_vb[64];

static void Bind(void) {
    UNICODE_STRING s;
#define R(n,p) RtlInitUnicodeString(&s,n); p=(void*)MmGetSystemRoutineAddress(&s)
    R(L"ZwSetInformationVirtualMemory",g_siv);
    R(L"KeInitializeApc",g_kia);
    R(L"KeAlertThread",g_kat);
    R(L"PsAcquireProcessExitSynchronization",g_pae);
    R(L"PsReleaseProcessExitSynchronization",g_pre);
#undef R
}

static BOOLEAN RngOk(PVOID p,SIZE_T n) {
    if(!p||!n||n>MX_TRANSFER) return FALSE;
    ULONG_PTR a=(ULONG_PTR)p, b=a+n-1;
    if(b<a) return FALSE;
    return b<=(ULONG_PTR)MmHighestUserAddress;
}
static BOOLEAN PtrOk(PVOID p){ return p&&(ULONG_PTR)p<=(ULONG_PTR)MmHighestUserAddress; }
static BOOLEAN ProtOk(ULONG f) {
    if(!f) return FALSE;
    static const ULONG M=PAGE_NOACCESS|PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|
        PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY|
        PAGE_GUARD|PAGE_NOCACHE|PAGE_WRITECOMBINE;
    if(f&~M) return FALSE;
    ULONG c=f&~(PAGE_GUARD|PAGE_NOCACHE|PAGE_WRITECOMBINE);
    switch(c){
    case PAGE_NOACCESS:case PAGE_READONLY:case PAGE_READWRITE:case PAGE_WRITECOPY:
    case PAGE_EXECUTE:case PAGE_EXECUTE_READ:case PAGE_EXECUTE_READWRITE:case PAGE_EXECUTE_WRITECOPY:
        break; default: return FALSE;
    }
    if((f&PAGE_GUARD)&&c==PAGE_NOACCESS) return FALSE;
    if((f&PAGE_NOCACHE)&&c==PAGE_NOACCESS) return FALSE;
    if((f&PAGE_WRITECOMBINE)&&c==PAGE_NOACCESS) return FALSE;
    return TRUE;
}
static NTSTATUS ProcGet(HANDLE pid,PEPROCESS*out) {
    *out=NULL;
    if(!pid||pid==(HANDLE)4) return STATUS_INVALID_PARAMETER;
    PEPROCESS p; NTSTATUS s=PsLookupProcessByProcessId(pid,&p);
    if(!NT_SUCCESS(s)) return s;
    if(p==PsInitialSystemProcess||p==PsGetCurrentProcess()){ObDereferenceObject(p);return STATUS_ACCESS_DENIED;}
    if(g_pae){s=g_pae(p);if(!NT_SUCCESS(s)){ObDereferenceObject(p);return s;}}
    *out=p; return STATUS_SUCCESS;
}
static void ProcPut(PEPROCESS p){if(!p)return;if(g_pre)g_pre(p);ObDereferenceObject(p);}

NTSTATUS DrvSetup(PDRIVER_OBJECT d,PUNICODE_STRING r) {
    UNREFERENCED_PARAMETER(r); Bind();
    LARGE_INTEGER t; KeQueryTickCount(&t);
    const WCHAR pre[]=L"\\Device\\vxcore_";
    RtlCopyMemory(g_vb,pre,sizeof(pre)-2);
    ULONG v=t.LowPart;
    for(int i=0;i<8;i++){ULONG n=(v>>(28-i*4))&0xF;g_vb[15+i]=(WCHAR)(n<10?L'0'+n:L'A'+n-10);}
    g_vb[23]=0;
    RtlInitUnicodeString(&g_dn,g_vb);
    RtlInitUnicodeString(&g_sl,L"\\DosDevices\\vxcore");
    IoDeleteSymbolicLink(&g_sl);
    NTSTATUS s=IoCreateDevice(d,0,&g_dn,VX_DEVICE_TYPE,0,FALSE,&g_dv);
    if(!NT_SUCCESS(s)) return s;
    s=IoCreateSymbolicLink(&g_sl,&g_dn);
    if(!NT_SUCCESS(s)){IoDeleteDevice(g_dv);g_dv=NULL;return s;}
    d->MajorFunction[IRP_MJ_CREATE]=d->MajorFunction[IRP_MJ_CLOSE]=
        (PDRIVER_DISPATCH)(ULONG_PTR)((void(*)(void))0);
    extern NTSTATUS Dp(PDEVICE_OBJECT,PIRP);
    extern NTSTATUS Ct(PDEVICE_OBJECT,PIRP);
    d->MajorFunction[IRP_MJ_CREATE]=Dp;
    d->MajorFunction[IRP_MJ_CLOSE]=Dp;
    d->MajorFunction[IRP_MJ_DEVICE_CONTROL]=Ct;
    extern void Ul(PDRIVER_OBJECT);
    d->DriverUnload=Ul;
    g_dv->Flags|=DO_BUFFERED_IO;
    g_dv->Flags&=~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT d,PUNICODE_STRING r) {
    UNREFERENCED_PARAMETER(d);UNREFERENCED_PARAMETER(r);
    LARGE_INTEGER t; KeQueryTickCount(&t);
    const WCHAR pre[]=L"\\Driver\\vxcore_";
    RtlCopyMemory(g_db,pre,sizeof(pre)-2);
    ULONG v=t.LowPart^0xDEADBEEF;
    for(int i=0;i<8;i++){ULONG n=(v>>(28-i*4))&0xF;g_db[15+i]=(WCHAR)(n<10?L'0'+n:L'A'+n-10);}
    g_db[23]=0;
    UNICODE_STRING dn; RtlInitUnicodeString(&dn,g_db);
    return IoCreateDriver(&dn,DrvSetup);
}

void Ul(PDRIVER_OBJECT d) {
    UNREFERENCED_PARAMETER(d);
    IoDeleteSymbolicLink(&g_sl);
    if(g_dv){IoDeleteDevice(g_dv);g_dv=NULL;}
}

NTSTATUS Dp(PDEVICE_OBJECT d,PIRP i) {
    UNREFERENCED_PARAMETER(d);
    if(!i) return STATUS_INVALID_PARAMETER;
    i->IoStatus.Status=STATUS_SUCCESS;i->IoStatus.Information=0;
    IoCompleteRequest(i,IO_NO_INCREMENT);return STATUS_SUCCESS;
}

static NTSTATUS BufChk(PVOID b,SIZE_T n){
    if(!b||!n||n>MX_TRANSFER) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

static NTSTATUS hAlloc(PALLOC_REQ q) {
    if(!q||!q->Size||q->Size>MX_TRANSFER) return STATUS_INVALID_PARAMETER;
    if(!ProtOk(q->Protect)) return STATUS_INVALID_PAGE_PROTECTION;
    PEPROCESS p; NTSTATUS s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    ULONG at=MEM_COMMIT|MEM_RESERVE;
    if(q->Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))
        at|=MEM_TARGETS_INVALID;
    KAPC_STATE ak; BOOLEAN at2=FALSE; PVOID b=NULL; SIZE_T os=0;
    __try{KeStackAttachProcess(p,&ak);at2=TRUE;
        SIZE_T z=0,sz=q->Size;
        s=ZwAllocateVirtualMemory(ZwCurrentProcess(),&b,z,&sz,at,q->Protect);
        if(NT_SUCCESS(s)){if(!PtrOk(b)){SIZE_T r=0;ZwFreeVirtualMemory(ZwCurrentProcess(),&b,&r,MEM_RELEASE);b=NULL;s=STATUS_INVALID_ADDRESS;}else os=sz;}
    }__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();b=NULL;}
    if(at2)KeUnstackDetachProcess(&ak);
    if(NT_SUCCESS(s)){q->RemoteBase=b;q->Size=os;}
    ProcPut(p); return s;
}

static NTSTATUS hRead(PREAD_REQ q) {
    if(!q) return STATUS_INVALID_PARAMETER;
    NTSTATUS s=BufChk(q->Buffer,q->Size); if(!NT_SUCCESS(s)) return s;
    if(!RngOk(q->Buffer,q->Size)||!RngOk(q->RemoteBase,q->Size)) return STATUS_INVALID_USER_BUFFER;
    PEPROCESS p; s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    PVOID t=ExAllocatePoolWithTag(NonPagedPoolNx,q->Size,MX_TAG);
    if(!t){ProcPut(p);return STATUS_INSUFFICIENT_RESOURCES;}
    SIZE_T c=0;
    __try{s=MmCopyVirtualMemory(p,q->RemoteBase,PsGetCurrentProcess(),t,q->Size,KernelMode,&c);}
    __except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    if(NT_SUCCESS(s)){
        __try{ProbeForWrite(q->Buffer,q->Size,1);RtlCopyMemory(q->Buffer,t,q->Size);}
        __except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    }
    ExFreePoolWithTag(t,MX_TAG); ProcPut(p); return s;
}

static NTSTATUS hWrite(PWRITE_REQ q) {
    if(!q) return STATUS_INVALID_PARAMETER;
    NTSTATUS s=BufChk(q->Buffer,q->Size); if(!NT_SUCCESS(s)) return s;
    if(!RngOk(q->Buffer,q->Size)||!RngOk(q->RemoteBase,q->Size)) return STATUS_INVALID_USER_BUFFER;
    PEPROCESS p; s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    PVOID t=ExAllocatePoolWithTag(NonPagedPoolNx,q->Size,MX_TAG);
    if(!t){ProcPut(p);return STATUS_INSUFFICIENT_RESOURCES;}
    __try{ProbeForRead(q->Buffer,q->Size,1);RtlCopyMemory(t,q->Buffer,q->Size);}
    __except(EXCEPTION_EXECUTE_HANDLER){ExFreePoolWithTag(t,MX_TAG);ProcPut(p);return GetExceptionCode();}
    KAPC_STATE ak; KeStackAttachProcess(p,&ak);
    PMDL m=IoAllocateMdl(q->RemoteBase,(ULONG)q->Size,FALSE,FALSE,NULL);
    s=STATUS_INSUFFICIENT_RESOURCES;
    if(m){
        BOOLEAN lk=FALSE;
        __try{MmProbeAndLockPages(m,KernelMode,IoReadAccess);lk=TRUE;}
        __except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
        if(lk){
            PVOID mv=MmMapLockedPagesSpecifyCache(m,KernelMode,MmCached,NULL,FALSE,NormalPagePriority);
            if(mv){
                s=MmProtectMdlSystemAddress(m,PAGE_READWRITE);
                if(NT_SUCCESS(s)){
                    __try{RtlCopyMemory(mv,t,q->Size);s=STATUS_SUCCESS;}
                    __except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
                }
                MmUnmapLockedPages(mv,m);
            }
            MmUnlockPages(m);
        }
        IoFreeMdl(m);
    }
    KeUnstackDetachProcess(&ak); ExFreePoolWithTag(t,MX_TAG); ProcPut(p); return s;
}

static NTSTATUS hProt(PPROT_REQ q) {
    if(!q||!q->Size||q->Size>MX_TRANSFER) return STATUS_INVALID_PARAMETER;
    if(!RngOk(q->RemoteBase,q->Size)) return STATUS_INVALID_ADDRESS;
    if(!ProtOk(q->NewProtect)) return STATUS_INVALID_PAGE_PROTECTION;
    PEPROCESS p; NTSTATUS s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    KAPC_STATE ak; BOOLEAN at=FALSE; ULONG old=0;
    __try{KeStackAttachProcess(p,&ak);at=TRUE;
        PVOID b=q->RemoteBase;SIZE_T n=q->Size;
        s=ZwProtectVirtualMemory(ZwCurrentProcess(),&b,&n,q->NewProtect,&old);
    }__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    if(at)KeUnstackDetachProcess(&ak);
    if(NT_SUCCESS(s))q->OldProtect=old;
    ProcPut(p);return s;
}

static NTSTATUS hFree(PFREE_REQ q) {
    if(!q||!PtrOk(q->RemoteBase)||q->Size>MX_TRANSFER) return STATUS_INVALID_PARAMETER;
    PEPROCESS p; NTSTATUS s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    KAPC_STATE ak; BOOLEAN at=FALSE;
    __try{KeStackAttachProcess(p,&ak);at=TRUE;
        PVOID b=q->RemoteBase;SIZE_T n=q->Size;
        s=ZwFreeVirtualMemory(ZwCurrentProcess(),&b,&n,MEM_RELEASE);
    }__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    if(at)KeUnstackDetachProcess(&ak);
    ProcPut(p);return s;
}

static NTSTATUS hCfg(PCFG_REQ q) {
    if(!q||!g_siv) return STATUS_INVALID_PARAMETER;
    if(!RngOk(q->RemoteBase,q->RangeSize)||q->Offset>=q->RangeSize) return STATUS_INVALID_ADDRESS;
    PEPROCESS p; NTSTATUS s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    HANDLE h=NULL;
    s=ObOpenObjectByPointer(p,OBJ_KERNEL_HANDLE,NULL,PROCESS_ALL_ACCESS,*PsProcessType,KernelMode,&h);
    if(!NT_SUCCESS(s)||!h){ProcPut(p);return s;}
    __try{
        VMRNG vr={q->RemoteBase,q->RangeSize};
        VMTGT vt={q->Offset,0x1};
        s=g_siv(h,6,1,&vr,&vt,sizeof(vt));
    }__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    ZwClose(h);ProcPut(p);return s;
}

static VOID NTAPI ApcKern(PKAPC a,NR_t*n,PVOID*c,PVOID*x,PVOID*y){
    UNREFERENCED_PARAMETER(n);UNREFERENCED_PARAMETER(c);UNREFERENCED_PARAMETER(x);UNREFERENCED_PARAMETER(y);
    ExFreePoolWithTag(a,MX_TAG);
}
static VOID NTAPI ApcRun(PKAPC a){ExFreePoolWithTag(a,MX_TAG);}

static NTSTATUS hApc(PAPC_REQ q) {
    if(!q||!PtrOk(q->StartRoutine)||!q->TargetTid) return STATUS_INVALID_PARAMETER;
    if(q->Argument&&!PtrOk(q->Argument)) return STATUS_INVALID_PARAMETER;
    if(!g_kia) return STATUS_NOT_FOUND;
    PETHREAD th; NTSTATUS s=PsLookupThreadByThreadId(q->TargetTid,&th);
    if(!NT_SUCCESS(s)||!th) return s;
    if(PsIsSystemThread(th)){ObDereferenceObject(th);return STATUS_ACCESS_DENIED;}
    PEPROCESS ow=IoThreadToProcess(th);
    if(!ow||PsGetProcessId(ow)!=q->TargetPid||ow==PsInitialSystemProcess){ObDereferenceObject(th);return STATUS_INVALID_PARAMETER;}
    PKAPC ak=(PKAPC)ExAllocatePoolWithTag(NonPagedPoolNx,sizeof(KAPC),MX_TAG);
    if(!ak){ObDereferenceObject(th);return STATUS_INSUFFICIENT_RESOURCES;}
    __try{g_kia(ak,(PKTHREAD)th,Orig,ApcKern,ApcRun,(NR_t)q->StartRoutine,UserMode,q->Argument);}
    __except(EXCEPTION_EXECUTE_HANDLER){ExFreePoolWithTag(ak,MX_TAG);ObDereferenceObject(th);return GetExceptionCode();}
    BOOLEAN ins=FALSE;
    __try{ins=KeInsertQueueApc(ak,NULL,NULL,0);}
    __except(EXCEPTION_EXECUTE_HANDLER){ExFreePoolWithTag(ak,MX_TAG);ObDereferenceObject(th);return GetExceptionCode();}
    if(!ins){ExFreePoolWithTag(ak,MX_TAG);ObDereferenceObject(th);return STATUS_UNSUCCESSFUL;}
    if(g_kat){__try{g_kat((PKTHREAD)th,UserMode);}__except(EXCEPTION_EXECUTE_HANDLER){}}
    ObDereferenceObject(th);return STATUS_SUCCESS;
}

static NTSTATUS hPeb(PPEB_REQ q) {
    if(!q) return STATUS_INVALID_PARAMETER;
    PEPROCESS p; NTSTATUS s=ProcGet(q->TargetPid,&p); if(!NT_SUCCESS(s)) return s;
    PVOID pb=NULL;
    __try{pb=PsGetProcessPeb(p);}__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();}
    if(NT_SUCCESS(s)){if(!PtrOk(pb))s=STATUS_NOT_FOUND;else q->PebAddress=pb;}
    ProcPut(p);return NT_SUCCESS(s)?(pb?STATUS_SUCCESS:STATUS_NOT_FOUND):s;
}

static NTSTATUS hEject(void){IoDeleteSymbolicLink(&g_sl);return STATUS_SUCCESS;}

NTSTATUS Ct(PDEVICE_OBJECT d,PIRP i) {
    UNREFERENCED_PARAMETER(d);
    NTSTATUS s=STATUS_INVALID_DEVICE_REQUEST;
    if(!i) return STATUS_INVALID_PARAMETER;
    if(KeGetCurrentIrql()>PASSIVE_LEVEL){i->IoStatus.Status=STATUS_INVALID_LEVEL;i->IoStatus.Information=0;IoCompleteRequest(i,IO_NO_INCREMENT);return STATUS_INVALID_LEVEL;}
    __try{
        PIO_STACK_LOCATION st=IoGetCurrentIrpStackLocation(i);
        if(!st){i->IoStatus.Status=s;i->IoStatus.Information=0;IoCompleteRequest(i,IO_NO_INCREMENT);return s;}
        ULONG code=st->Parameters.DeviceIoControl.IoControlCode;
        ULONG in=st->Parameters.DeviceIoControl.InputBufferLength;
        PVOID b=i->AssociatedIrp.SystemBuffer;
        if(code==IOCTL_UNLOAD_SELF){s=hEject();goto end;}
        if(!b){s=STATUS_INVALID_PARAMETER;goto end;}
#define CHK(C,T,fn) case C:if(in<sizeof(T)){s=STATUS_INFO_LENGTH_MISMATCH;break;}s=fn((T*)b);if(NT_SUCCESS(s))i->IoStatus.Information=sizeof(T);break
        switch(code){
        CHK(IOCTL_ALLOCATE_MEMORY,ALLOC_REQ,hAlloc);
        CHK(IOCTL_WRITE_MEMORY,   WRITE_REQ,hWrite);
        CHK(IOCTL_READ_MEMORY,    READ_REQ, hRead);
        CHK(IOCTL_PROTECT_MEMORY, PROT_REQ, hProt);
        CHK(IOCTL_FREE_MEMORY,    FREE_REQ, hFree);
        CHK(IOCTL_CFG_SET_TARGET, CFG_REQ,  hCfg);
        CHK(IOCTL_GET_PEB,        PEB_REQ,  hPeb);
        CHK(IOCTL_INVOKE_REMOTE,  APC_REQ,  hApc);
        default:s=STATUS_INVALID_DEVICE_REQUEST;
        }
#undef CHK
    end:;}__except(EXCEPTION_EXECUTE_HANDLER){s=GetExceptionCode();if(i)i->IoStatus.Information=0;}
    if(i){i->IoStatus.Status=s;IoCompleteRequest(i,IO_NO_INCREMENT);}
    return s;
}
