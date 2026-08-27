#include <Windows.h>
#include <thread>

void payload()
{
    MessageBoxA(NULL, "yubx.dll loaded", "yubx", MB_OK);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        std::thread(payload).detach();
    }
    return TRUE;
}
