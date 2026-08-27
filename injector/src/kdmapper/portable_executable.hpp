#pragma once
#include <Windows.h>
#include <vector>
#include <string>

namespace pe
{
    struct RelocEntry {
        ULONG64 address;
        USHORT* item;
        ULONG32 count;
    };

    struct ImportFn {
        std::string name;
        ULONG64* address;
    };

    struct ImportMod {
        std::string module_name;
        std::vector<ImportFn> fns;
    };

    using vec_relocs  = std::vector<RelocEntry>;
    using vec_imports = std::vector<ImportMod>;

    PIMAGE_NT_HEADERS64 NtHdrs(void* base);
    vec_relocs  GetRelocs(void* base);
    vec_imports GetImports(void* base);
}
