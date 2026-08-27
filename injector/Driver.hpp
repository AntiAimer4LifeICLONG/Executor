#pragma once
#include <Windows.h>
#include <winternl.h>
#include <string>
#include <filesystem>
#pragma comment(lib,"ntdll.lib")
extern "C" NTSTATUS NTAPI NtLoadDriver(PUNICODE_STRING);
extern "C" NTSTATUS NTAPI NtUnloadDriver(PUNICODE_STRING);
extern "C" NTSTATUS NTAPI RtlAdjustPrivilege(ULONG,BOOLEAN,BOOLEAN,PBOOLEAN);
namespace sdrv {
constexpr wchar_t NT_PATH[] =L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\vxcore";
constexpr wchar_t SVC_NAME[]=L"vxcore";
static bool _RSet(HKEY rt,const wchar_t* sub,const wchar_t* nm,DWORD ty,const void* d,DWORD sz){
    HKEY k=nullptr;
    if(RegCreateKeyExW(rt,sub,0,nullptr,0,KEY_SET_VALUE,nullptr,&k,nullptr)!=ERROR_SUCCESS)return false;
    bool ok=RegSetValueExW(k,nm,0,ty,(const BYTE*)d,sz)==ERROR_SUCCESS;
    RegCloseKey(k);return ok;
}
static void _RDel(const wchar_t* sub){RegDeleteTreeW(HKEY_LOCAL_MACHINE,sub);}
static bool Load(const std::wstring& path){
    BOOLEAN p=FALSE;RtlAdjustPrivilege(10,TRUE,FALSE,&p);
    std::wstring np=L"\\??\\"+path;
    constexpr wchar_t sub[]=L"SYSTEM\\CurrentControlSet\\Services\\vxcore";
    DWORD t=1,st=3,e=1;
    _RSet(HKEY_LOCAL_MACHINE,sub,L"ImagePath",REG_EXPAND_SZ,np.c_str(),(DWORD)((np.size()+1)*2));
    _RSet(HKEY_LOCAL_MACHINE,sub,L"Type",REG_DWORD,&t,4);
    _RSet(HKEY_LOCAL_MACHINE,sub,L"Start",REG_DWORD,&st,4);
    _RSet(HKEY_LOCAL_MACHINE,sub,L"ErrorControl",REG_DWORD,&e,4);
    UNICODE_STRING us{};RtlInitUnicodeString(&us,NT_PATH);
    NTSTATUS s=NtLoadDriver(&us);
    if(s!=0&&s!=(NTSTATUS)0xC0000010){_RDel(sub);return false;}
    return true;
}
static void Unload(){
    BOOLEAN p=FALSE;RtlAdjustPrivilege(10,TRUE,FALSE,&p);
    UNICODE_STRING us{};RtlInitUnicodeString(&us,NT_PATH);
    NtUnloadDriver(&us);
    constexpr wchar_t sub[]=L"SYSTEM\\CurrentControlSet\\Services\\vxcore";
    _RDel(sub);
}
}
