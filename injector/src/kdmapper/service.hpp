#pragma once
#include <string>
#include "nt.hpp"

namespace svc
{
    NTSTATUS Install(const std::wstring& drv_path, const std::wstring& svc_name);
    NTSTATUS Remove(const std::wstring& svc_name);
}
