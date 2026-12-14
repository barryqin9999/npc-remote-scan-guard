#include "cli_main.hpp"
#include "../service/pipe_server.hpp"
#include "../service/scm_service.hpp"
#include "../storage/state_store.hpp"

#include <algorithm>
#include <iostream>

namespace npcguard {
namespace {
std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr)) return {};
    return out;
}
std::wstring DefaultConfig() {
    std::wstring exe(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (!n || n >= exe.size()) return L"npc-guard.json";
    exe.resize(n); auto pos = exe.find_last_of(L"\\/");
    return (pos == std::wstring::npos ? L"" : exe.substr(0, pos + 1)) + L"npc-guard.json";
}
std::string Quote(const std::string& text) { return "\"" + JsonEscape(text) + "\""; }
std::string StatusValue(const std::string& response, const char* key) {
    const auto pos = response.find(std::string("\"") + key + "\":");
    if (pos == std::string::npos) return "?";
    const auto start = response.find_first_not_of(" \t\r\n", pos + std::strlen(key) + 3);
    if (start == std::string::npos) return "?";
    const auto end = response.find_first_of(",} \t\r\n", start);
    return response.substr(start, end - start);
}
std::string List(const std::vector<std::string>& items) {
    std::string out = "["; for (const auto& item : items) { if (out.size() > 1) out += ','; out += Quote(item); } return out + ']';
}
int Error(const std::string& message, bool json) {
    if (json) std::cout << "{\"ok\":false,\"code\":2,\"error\":" << Quote(message) << ",\"data\":{}}\n";
    else std::cerr << message << '\n';
    return static_cast<int>(ExitCode::InvalidArgsOrConfig);
}
}

int RunCliMain(int argc, wchar_t* argv[]) {
    std::vector<std::wstring> args;
    bool json = false;
    for (int i = 1; i < argc; ++i) { if (std::wstring(argv[i]) == L"--json") json = true; else args.emplace_back(argv[i]); }
    if (args.empty()) return Error("Missing command", json);
    if (args[0] == L"service") {
        if (args.size() < 2) return Error("Missing service command", json);
        if (args[1] == L"uninstall" && args.size() == 2) return static_cast<int>(UninstallWindowsService(json));
        if (args[1] != L"run" && args[1] != L"install") return Error("Invalid service command", json);
        std::wstring path; bool console = false;
        for (size_t i = 2; i < args.size(); ++i) {
            if (args[i] == L"--console" && args[1] == L"run" && !console) console = true;
            else if (args[i] == L"--config" && i + 1 < args.size() && path.empty()) path = args[++i];
            else return Error("Invalid service option", json);
        }
        if (args[1] == L"install") return static_cast<int>(InstallWindowsService(path, json));
        return static_cast<int>(console ? RunConsoleDaemon(path) : RunAsScmService(path));
    }
    if (args.size() >= 2 && args[0] == L"config" && args[1] == L"check") {
        std::wstring path = DefaultConfig();
        if (args.size() == 4 && args[2] == L"--path") path = args[3];
        else if (args.size() != 2) return Error("Invalid config check options", json);
        GuardConfig cfg; const auto result = LoadAndValidateConfig(path, cfg);
        if (json) std::cout << "{\"valid\":" << (result.valid ? "true" : "false") << ",\"warnings\":" << List(result.warnings) << ",\"errors\":" << List(result.errors) << "}\n";
        else { std::cout << (result.valid ? "Configuration valid\n" : "Configuration invalid\n"); for (const auto& e : result.errors) std::cerr << e << '\n'; for (const auto& w : result.warnings) std::cerr << w << '\n'; }
        return static_cast<int>(result.valid ? ExitCode::Ok : ExitCode::InvalidArgsOrConfig);
    }
    std::string cmd, params = "{}";
    if (args[0] == L"status" && args.size() == 1) cmd = "status";
    else if (args[0] == L"bans" && args.size() == 2 && args[1] == L"list") cmd = "bans.list";
    else if (args[0] == L"unban" && args.size() == 2) { cmd = "unban"; params = "{\"ip\":" + Quote(Utf8(args[1])) + '}'; }
    else if (args[0] == L"whitelist" && args.size() >= 2) {
        if (args[1] == L"list" && args.size() == 2) cmd = "whitelist.list";
        else if ((args[1] == L"add" || args[1] == L"remove") && args.size() == 3) { cmd = "whitelist." + Utf8(args[1]); params = "{\"entry\":" + Quote(Utf8(args[2])) + '}'; }
    } else if (args[0] == L"mode" && args.size() == 2 && (args[1] == L"observe" || args[1] == L"enforce")) {
        cmd = "mode"; params = "{\"mode\":" + Quote(Utf8(args[1])) + '}';
    } else if (args[0] == L"config" && args.size() == 2 && args[1] == L"reload") cmd = "config.reload";
    else if (args[0] == L"diag" && args.size() == 2 && args[1] == L"stop") cmd = "diag.stop";
    else if (args[0] == L"diag" && args.size() == 4 && args[1] == L"start" && args[2] == L"--minutes") {
        const std::wstring& v = args[3];
        if (v.empty() || v.size() > 3 || !std::all_of(v.begin(), v.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; })) return Error("Invalid diagnostic minutes", json);
        const int minutes = std::stoi(v);
        if (minutes < 1 || minutes > 120) return Error("Diagnostic minutes must be 1..120", json);
        cmd = "diag.start"; params = "{\"minutes\":" + std::to_string(minutes) + '}';
    }
    if (cmd.empty()) return Error("Invalid command", json);
    std::string response, err;
    const ExitCode transport = SendPipeRequest(GetEnvW(L"NPC_GUARD_PIPE_SUFFIX"), "{\"cmd\":" + Quote(cmd) + ",\"args\":" + params + ",\"req_id\":\"cli\"}", response, err);
    if (transport != ExitCode::Ok) {
        if (json) std::cout << "{\"ok\":false,\"code\":" << static_cast<int>(transport) << ",\"error\":" << Quote(err) << ",\"data\":{}}\n";
        else std::cerr << err << '\n';
        return static_cast<int>(transport);
    }
    std::cout << response << '\n';
    if (!json && cmd == "status" && response.find("\"ok\":true") != std::string::npos) {
        const auto value = [&](const char* key) { return StatusValue(response, key); };
        std::cout << "Micro-delay: ";
        if (value("micro_delay_enabled") == "true") {
            std::cout << "ON: " << value("micro_delay_min_ms") << '-' << value("micro_delay_max_ms")
                      << "ms, slots " << value("active_delay_slots") << '/' << value("micro_delay_max_slots")
                      << ", overflows " << value("delay_slot_overflows");
        } else std::cout << "OFF";
        std::cout << "\nScan guard: " << (value("scan_guard_enabled") == "true" ? "ON" : "OFF")
                  << ", short connections " << value("short_conn_total") << ", ring overflows " << value("short_conn_ring_overflows")
                  << ", bans " << value("scan_bans_total") << ", would ban " << value("scan_would_ban_total") << '\n';
        std::cout << "Slow auth bans: " << value("slow_bans_total")
                  << ", slow scan bans: " << value("slow_scan_bans_total")
                  << ", distributed scan bans: " << value("dist_scan_bans_total")
                  << ", scan storm: " << (value("scan_storm_active") == "true" ? "ON" : "OFF")
                  << ", watched subnets: " << value("watched_subnets_count") << '\n';
    }
    const auto code = response.find("\"code\"");
    if (code == std::string::npos) return static_cast<int>(ExitCode::RuntimeError);
    const auto colon = response.find(':', code + 6);
    if (colon == std::string::npos) return static_cast<int>(ExitCode::RuntimeError);
    const auto digit = response.find_first_not_of(" \t\r\n", colon + 1);
    if (digit == std::string::npos || response[digit] < '0' || response[digit] > '6') return static_cast<int>(ExitCode::RuntimeError);
    return response[digit] - '0';
}
} // namespace npcguard
