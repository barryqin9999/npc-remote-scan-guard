#pragma once
#include "json_lite.hpp"
#include <windows.h>
struct Reply { int code=1; std::string error; Json data; bool ok=false; };
Reply request(const std::wstring& suffix,const std::string& cmd,const std::string& args="{}");
std::wstring wide(const std::string& s);
std::string narrow(const std::wstring& s);
