#pragma once
#include "src/kdmapper/intel_driver.hpp"
#include "src/kdmapper/kdmapper.hpp"
#include "src/kdmapper/utils.hpp"
#include "../shared/ioctls.h"
#include <string>
#include <vector>
namespace ldr {
static bool AlreadyLoaded(){
    HANDLE h=CreateFileW(L"\\\\.\\vxcore",0,0,nullptr,OPEN_EXISTING,0,nullptr);
    if(h!=INVALID_HANDLE_VALUE){CloseHandle(h);return true;}
    return false;
}
static bool Eject(){
    HANDLE h=CreateFileW(L"\\\\.\\vxcore",0xC0000000,3,nullptr,OPEN_EXISTING,0,nullptr);
    if(h==INVALID_HANDLE_VALUE)return true;
    DWORD br=0;
    BOOL ok=DeviceIoControl(h,IOCTL_UNLOAD_SELF,nullptr,0,nullptr,0,&br,nullptr);
    CloseHandle(h);if(!ok)return false;
    for(int i=0;i<50;i++){
        HANDLE c=CreateFileW(L"\\\\.\\vxcore",0,0,nullptr,OPEN_EXISTING,0,nullptr);
        if(c==INVALID_HANDLE_VALUE)return true;
        CloseHandle(c);Sleep(20);
    }
    return false;
}
static bool Deploy(const std::wstring& sysPath,const std::wstring&){
    if(AlreadyLoaded()){if(!Eject())return false;}
    if(!NT_SUCCESS(hdrv::Init()))return false;
    std::vector<uint8_t> raw;
    if(!vutil::FileRead(sysPath,&raw)){hdrv::Stop();return false;}
    NTSTATUS ec=0;
    ULONG64 res=drvm::Deploy(raw.data(),0,0,false,true,drvm::AllocMode::Pool,false,nullptr,&ec);
    hdrv::Stop();if(!res)return false;return NT_SUCCESS(ec);
}
}
