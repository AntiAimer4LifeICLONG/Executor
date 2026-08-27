#include "portable_executable.hpp"

#include <Windows.h>
#include <string>

PIMAGE_NT_HEADERS64 pe::NtHdrs(void* base) {
    const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return nullptr;
    const auto nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(reinterpret_cast<ULONG64>(base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return nullptr;
    return nt;
}

pe::vec_relocs pe::GetRelocs(void* base) {
    const PIMAGE_NT_HEADERS64 nt = NtHdrs(base);
    if (!nt)
        return {};

    vec_relocs out;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    if (!rva)
        return {};

    auto cur = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reinterpret_cast<ULONG64>(base) + rva);
    const auto end = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
        reinterpret_cast<ULONG64>(cur) + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);

    while (cur < end && cur->SizeOfBlock) {
        RelocEntry e;
        e.address = reinterpret_cast<ULONG64>(base) + cur->VirtualAddress;
        e.item    = reinterpret_cast<USHORT*>(reinterpret_cast<ULONG64>(cur) + sizeof(IMAGE_BASE_RELOCATION));
        e.count   = (cur->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
        out.push_back(e);
        cur = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reinterpret_cast<ULONG64>(cur) + cur->SizeOfBlock);
    }

    return out;
}

pe::vec_imports pe::GetImports(void* base) {
    const PIMAGE_NT_HEADERS64 nt = NtHdrs(base);
    if (!nt)
        return {};

    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva)
        return {};

    vec_imports out;
    auto desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(reinterpret_cast<ULONG64>(base) + rva);

    while (desc->FirstThunk) {
        ImportMod m;
        m.module_name = std::string(reinterpret_cast<char*>(reinterpret_cast<ULONG64>(base) + desc->Name));

        auto ft  = reinterpret_cast<PIMAGE_THUNK_DATA64>(reinterpret_cast<ULONG64>(base) + desc->FirstThunk);
        auto oft = reinterpret_cast<PIMAGE_THUNK_DATA64>(reinterpret_cast<ULONG64>(base) + desc->OriginalFirstThunk);

        while (oft->u1.Function) {
            ImportFn fn;
            auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(reinterpret_cast<ULONG64>(base) + oft->u1.AddressOfData);
            fn.name    = ibn->Name;
            fn.address = &ft->u1.Function;
            m.fns.push_back(fn);
            ++oft;
            ++ft;
        }

        out.push_back(m);
        ++desc;
    }

    return out;
}
