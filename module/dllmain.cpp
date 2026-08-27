#include "pch.h"
#include <Windows.h>
#include <WinSock2.h>
#include <cstdint>
#include <string>
#include <thread>
#pragma comment(lib,"ws2_32.lib")

using u64 = unsigned long long;
using u32 = unsigned int;

static HMODULE g_Self = nullptr;

namespace ox {

static u64 gBase = 0;

static u64 Rebase(u64 off) {
    return gBase + off;
}

namespace off {
    static u64 LS      = 0x0;
    static u64 DecLS   = 0x0;
    static u64 ExecVM  = 0x0;
}

static u64 GetLS() {
    if (!off::LS) return 0;
    auto fn = reinterpret_cast<u64(*)()>(Rebase(off::LS));
    return fn ? fn() : 0;
}

static u64 DecryptLS(u64 raw) {
    if (!off::DecLS) return raw;
    auto fn = reinterpret_cast<u64(*)(u64)>(Rebase(off::DecLS));
    return fn ? fn(raw) : raw;
}

static int ExecScript(u64 L, const char* src) {
    if (!off::ExecVM || !L || !src) return 0;
    auto fn = reinterpret_cast<int(*)(u64, const char*, size_t, const char*)>(Rebase(off::ExecVM));
    return fn ? fn(L, src, strlen(src), "=oxygen") : 0;
}

typedef struct lua_State lua_State;
typedef int(*lua_CFunction)(lua_State*);

static int ox_identify(lua_State*) {
    return 0;
}

static int ox_getgenv(lua_State*) {
    return 1;
}

static int ox_loadstr(lua_State*) {
    return 1;
}

static int ox_httpget(lua_State*) {
    return 1;
}

static void SetupEnv(u64 L) {
    struct { const char* name; lua_CFunction fn; } fns[] = {
        {"identifyexecutor", ox_identify},
        {"getexecutorname",  ox_identify},
        {"getgenv",          ox_getgenv},
        {"loadstring",       ox_loadstr},
        {"HttpGet",          ox_httpget},
    };
    (void)fns; (void)L;
}

static void Listen() {
    WSADATA wd; WSAStartup(MAKEWORD(2,2),&wd);
    SOCKET srv=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(srv==INVALID_SOCKET){WSACleanup();return;}
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=htons(9002);
    if(bind(srv,(sockaddr*)&addr,sizeof(addr))!=0){closesocket(srv);WSACleanup();return;}
    listen(srv,1);
    for(;;){
        SOCKET cl=accept(srv,nullptr,nullptr);
        if(cl==INVALID_SOCKET)continue;
        std::string buf;buf.resize(0x100000);
        int n=recv(cl,(char*)buf.data(),(int)buf.size(),0);
        if(n>0){
            buf.resize(n);
            u64 rawLS=GetLS();
            u64 L=rawLS?DecryptLS(rawLS):0;
            if(L){SetupEnv(L);ExecScript(L,buf.c_str());}
        }
        closesocket(cl);
    }
    closesocket(srv);WSACleanup();
}

static void Run() {
    gBase=(u64)GetModuleHandleA("RobloxPlayerBeta.exe");
    if(!gBase)return;
    std::thread(Listen).detach();
}

}

BOOL APIENTRY DllMain(HMODULE hMod,DWORD reason,LPVOID) {
    if(reason==DLL_PROCESS_ATTACH){
        g_Self=hMod;
        DisableThreadLibraryCalls(hMod);
        std::thread(ox::Run).detach();
    }
    return TRUE;
}
