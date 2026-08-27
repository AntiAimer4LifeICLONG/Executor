#pragma once
#include <vector>
#include <Windows.h>
#include <TlHelp32.h>
#include "../shared/ioctls.h"

extern HANDLE g_Dev;
extern DWORD  g_Pid;

HANDLE g_Proc   = NULL;
DWORD  g_OldProt = 0;

static inline bool _Ctl(DWORD code, void* buf, DWORD n) {
    DWORD r=0;
    return DeviceIoControl(g_Dev,code,buf,n,buf,n,&r,nullptr)!=0;
}

template<typename T>
T Rd(uintptr_t a) {
    T v{};
    READ_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)a,&v,sizeof(T)};
    _Ctl(IOCTL_READ_MEMORY,&q,sizeof(q));
    return v;
}

bool Rd(uintptr_t a,void* dst,size_t n) {
    READ_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)a,dst,n};
    return _Ctl(IOCTL_READ_MEMORY,&q,sizeof(q));
}

template<typename T>
bool Wr(uintptr_t a,const T& v) {
    WRITE_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)a,(PVOID)&v,sizeof(T)};
    return _Ctl(IOCTL_WRITE_MEMORY,&q,sizeof(q));
}

bool Wr(uintptr_t a,const void* src,size_t n) {
    constexpr size_t kPg=0x1000;
    for(size_t off=0;off<n;off+=kPg) {
        size_t chunk=n-off<kPg?n-off:kPg;
        WRITE_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)(a+off),(PVOID)((const uint8_t*)src+off),chunk};
        if(!_Ctl(IOCTL_WRITE_MEMORY,&q,sizeof(q))) return false;
    }
    return true;
}

bool Protect(uintptr_t a,SIZE_T n,DWORD pr) {
    PROT_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)a,n,pr,0};
    if(!_Ctl(IOCTL_PROTECT_MEMORY,&q,sizeof(q))) return false;
    g_OldProt=q.OldProtect; return true;
}

uintptr_t Alloc(SIZE_T n,DWORD pr) {
    ALLOC_REQ q{(HANDLE)(ULONG_PTR)g_Pid,n,pr,nullptr};
    return _Ctl(IOCTL_ALLOCATE_MEMORY,&q,sizeof(q))?(uintptr_t)q.RemoteBase:0;
}

bool Free(uintptr_t a,SIZE_T n=0) {
    FREE_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)a,n};
    return _Ctl(IOCTL_FREE_MEMORY,&q,sizeof(q));
}

uintptr_t Peb() {
    PEB_REQ q{(HANDLE)(ULONG_PTR)g_Pid,nullptr};
    return _Ctl(IOCTL_GET_PEB,&q,sizeof(q))?(uintptr_t)q.PebAddress:0;
}

bool Apc(DWORD tid,uintptr_t fn,uintptr_t arg) {
    APC_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(HANDLE)(ULONG_PTR)tid,(PVOID)fn,(PVOID)arg};
    return _Ctl(IOCTL_INVOKE_REMOTE,&q,sizeof(q))!=0;
}

std::vector<DWORD> Tids(DWORD pid) {
    std::vector<DWORD> out;
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
    if(s==INVALID_HANDLE_VALUE) return out;
    THREADENTRY32 te{sizeof(te)};
    for(BOOL ok=Thread32First(s,&te);ok;ok=Thread32Next(s,&te))
        if(te.th32OwnerProcessID==pid) out.push_back(te.th32ThreadID);
    CloseHandle(s); return out;
}

bool CfgValid(uintptr_t base,uintptr_t va) {
    DWORD rva=(DWORD)(va-base);
    auto dos=Rd<IMAGE_DOS_HEADER>(base);
    if(dos.e_magic!=IMAGE_DOS_SIGNATURE) return false;
    auto nt=Rd<IMAGE_NT_HEADERS>(base+dos.e_lfanew);
    if(nt.Signature!=IMAGE_NT_SIGNATURE) return false;
    auto& lc=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if(!lc.VirtualAddress||lc.Size<0x94) return true;
    uint8_t buf[0x94]{};
    if(!Rd(base+lc.VirtualAddress,buf,sizeof(buf))) return true;
    uint32_t fl=*(uint32_t*)(buf+0x90);
    if(!(fl&0x400)) return true;
    uint64_t tbl=*(uint64_t*)(buf+0x80),cnt=*(uint64_t*)(buf+0x88);
    if(!tbl||!cnt||cnt>0x80000) return true;
    DWORD stride=4+((fl>>28)&0xF);
    std::vector<uint8_t> gf((size_t)(cnt*stride));
    if(!Rd(tbl,gf.data(),gf.size())) return false;
    for(uint64_t i=0;i<cnt;i++){
        if(*(DWORD*)(gf.data()+i*stride)!=rva) continue;
        if(stride>4&&(gf[i*stride+4]&0x02)) return false;
        return true;
    }
    return false;
}

bool CfgMark(uintptr_t base,SIZE_T range,uintptr_t off) {
    CFG_REQ q{(HANDLE)(ULONG_PTR)g_Pid,(PVOID)base,range,off};
    return _Ctl(IOCTL_CFG_SET_TARGET,&q,sizeof(q));
}

DWORD Pid(const char* nm) {
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(s==INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{sizeof(pe)};
    for(BOOL ok=Process32First(s,&pe);ok;ok=Process32Next(s,&pe))
        if(!_stricmp(pe.szExeFile,nm)){CloseHandle(s);return pe.th32ProcessID;}
    CloseHandle(s);return 0;
}

MODULEENTRY32 Mod(DWORD pid,const char* nm) {
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
    if(s==INVALID_HANDLE_VALUE) return{};
    MODULEENTRY32 me{sizeof(me)};
    for(BOOL ok=Module32First(s,&me);ok;ok=Module32Next(s,&me))
        if(!_stricmp(me.szModule,nm)){CloseHandle(s);return me;}
    CloseHandle(s);return{};
}

uintptr_t Proc(uintptr_t b,const char* nm) {
    auto d=Rd<IMAGE_DOS_HEADER>(b);
    auto nt=Rd<IMAGE_NT_HEADERS>(b+d.e_lfanew);
    auto& ex=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if(!ex.VirtualAddress||!ex.Size) return 0;
    auto ed=Rd<IMAGE_EXPORT_DIRECTORY>(b+ex.VirtualAddress);
    std::vector<DWORD> names(ed.NumberOfNames),fns(ed.NumberOfFunctions);
    std::vector<WORD> ords(ed.NumberOfNames);
    if(!Rd(b+ed.AddressOfNames,names.data(),4*names.size())||
       !Rd(b+ed.AddressOfNameOrdinals,ords.data(),2*ords.size())||
       !Rd(b+ed.AddressOfFunctions,fns.data(),4*fns.size())) return 0;
    char buf[256];
    for(size_t i=0;i<names.size();++i){
        if(!Rd(b+names[i],buf,256)) continue;
        buf[255]=0;
        if(!strcmp(buf,nm)){WORD o=ords[i];if(o>=fns.size())return 0;return b+fns[o];}
    }
    return 0;
}

uintptr_t Hb(uintptr_t j) {
    for(uintptr_t i=0;i<0x400;i+=0x10){
        uintptr_t b=Rd<uintptr_t>(j+i);
        if(!b) continue;
        if(Rd<int>(b+0x28)<16){if(Rd<std::string>(b+0x18)=="Heartbeat")return b;}
    }
    return 0;
}

uintptr_t Job(uintptr_t arr,const char* nm) {
    size_t el=strlen(nm);
    for(uintptr_t i=0;i<0x400;i+=0x10){
        uintptr_t b=Rd<uintptr_t>(arr+i);if(!b)continue;
        size_t ln=(size_t)Rd<uint64_t>(b+0x28);if(ln!=el)continue;
        char buf[64]={};if(el>=sizeof(buf))continue;
        if(ln<16)Rd(b+0x18,buf,ln);
        else{uintptr_t hp=Rd<uintptr_t>(b+0x18);if(hp)Rd(hp,buf,ln);}
        if(!strcmp(buf,nm))return b;
    }
    return 0;
}

std::vector<BYTE> Pull(uintptr_t f) {
    MEMORY_BASIC_INFORMATION m;VirtualQuery((void*)f,&m,sizeof(m));
    std::vector<BYTE> sc;sc.reserve(4096);
    for(size_t i=0;i<m.RegionSize;++i){
        BYTE v=*(BYTE*)(f+i);sc.push_back(v);
        if(i>=2&&sc[i]==0xCC&&sc[i-1]==0xCC&&sc[i-2]==0xCC)break;
    }
    return sc;
}

void Patch(std::vector<BYTE>& d,uint64_t s,uint64_t r) {
    for(size_t i=0;i+9<d.size();++i){
        if((d[i]==0x48||d[i]==0x49)&&d[i+1]>=0xB8&&d[i+1]<=0xBF){
            uint64_t m=*(uint64_t*)(&d[i+2]);uint32_t o=*(uint32_t*)(&d[i+2]);
            if((uint64_t)m-o==s){uintptr_t nr=(uintptr_t)(r+o);memcpy(&d[i+2],&nr,8);}
        }
    }
}
