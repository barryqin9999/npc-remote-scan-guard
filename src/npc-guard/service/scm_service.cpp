#include "scm_service.hpp"
#include "ddns_resolver.hpp"
#include "pipe_server.hpp"
#include "../engine/guard_engine.hpp"
#include "../storage/logger.hpp"
#include "../storage/state_store.hpp"

#include <atomic>
#include <iostream>

namespace npcguard {
namespace {
HANDLE stop_event = nullptr;
SERVICE_STATUS_HANDLE status_handle = nullptr;
SERVICE_STATUS service_status{};
std::wstring service_config;
ExitCode service_result = ExitCode::RuntimeError;

std::wstring ExecutablePath() {
    std::wstring path(32768, L'\0'); const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!n || n >= path.size()) return {}; path.resize(n); return path;
}
std::wstring Directory(const std::wstring& path) { const auto n = path.find_last_of(L"\\/"); return n == std::wstring::npos ? L"." : path.substr(0, n); }
void Report(DWORD state, DWORD error = NO_ERROR) {
    if (!status_handle) return;
    service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS; service_status.dwCurrentState = state;
    service_status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    service_status.dwWin32ExitCode = error; service_status.dwWaitHint = state == SERVICE_STOP_PENDING || state == SERVICE_START_PENDING ? 30000 : 0;
    SetServiceStatus(status_handle, &service_status);
}
DWORD WINAPI Control(DWORD control, DWORD, void*, void*) {
    if ((control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) && stop_event) { Report(SERVICE_STOP_PENDING); SetEvent(stop_event); }
    return NO_ERROR;
}
BOOL WINAPI ConsoleControl(DWORD control) {
    if (control == CTRL_C_EVENT || control == CTRL_BREAK_EVENT || control == CTRL_CLOSE_EVENT) { if (stop_event) SetEvent(stop_event); return TRUE; } return FALSE;
}
struct ScopedHandle {
    HANDLE handle = nullptr;
    ~ScopedHandle() { if (handle) CloseHandle(handle); }
};
ExitCode RunDaemon(const std::wstring& input) {
    const std::wstring mmf_suffix = GetEnvW(L"NPC_GUARD_MMF_SUFFIX");
    const std::wstring mutex_name = mmf_suffix.empty() ? L"Global\\NpcGuardDaemon" : (L"Local\\NpcGuardDaemon" + mmf_suffix);
    ScopedHandle instance_mutex{CreateMutexW(nullptr, FALSE, mutex_name.c_str())};
    const DWORD mutex_err = GetLastError();
    if (!instance_mutex.handle) return mutex_err == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError;
    if (mutex_err == ERROR_ALREADY_EXISTS) return ExitCode::RuntimeError;
    const std::wstring config_path = input.empty() ? Directory(ExecutablePath()) + L"\\npc-guard.json" : input;
    const std::wstring directory = Directory(config_path); const std::wstring state_path = directory + L"\\state.json";
    GuardConfig cfg; const auto validation = LoadAndValidateConfig(config_path, cfg);
    if (!validation.valid) return ExitCode::InvalidArgsOrConfig;
    GuardLogger logger; logger.Initialize(directory + L"\\logs", cfg.log_level, cfg.log_retention_days, cfg.log_max_total_mib);
    BanSnapshotWriter writer; std::string error;
    if (!writer.Initialize(GetEnvW(L"NPC_GUARD_MMF_SUFFIX"), error)) return ExitCode::RuntimeError;
    ConnSlotsReader reader; reader.SetSuffix(GetEnvW(L"NPC_GUARD_MMF_SUFFIX"));
    GuardEngine engine(writer, reader);
    engine.SetCallbacks({[&](LogLevel level, const std::string& category, const std::string& message) { logger.Log(level, category, message); }, []() {}});
    engine.ApplyConfig(cfg);
    PersistedState state; bool existed = false;
    bool clock_rollback = false;
    if (!LoadState(state_path, state, existed, error)) { writer.PublishRevoked(QueryQpcNow()); return ExitCode::RuntimeError; }
    if (existed && !engine.RestoreState(state, QueryUtcEpochSec(), QueryQpcNow())) {
        if (!engine.IsDegradedReadOnly()) { writer.PublishRevoked(QueryQpcNow()); return ExitCode::RuntimeError; }
        clock_rollback = true;
        logger.Log(LogLevel::A, "clock_rollback", "Entering degraded read-only mode due to UTC clock rollback");
    }
    if (!engine.StartEventSubscriptions(IsEnvTruthy(L"NPC_GUARD_DISABLE_WEVT"), error)) logger.Log(LogLevel::A, "wevt", error);
    std::atomic<bool> ddns_refresh_now{false};
    auto reload = [&](std::string& err) {
        GuardConfig next; auto result = LoadAndValidateConfig(config_path, next);
        if (!result.valid) { err = result.errors.empty() ? "Invalid configuration" : result.errors.front(); return false; }
        engine.ApplyConfig(next); logger.UpdatePolicy(next.log_level, next.log_retention_days, next.log_max_total_mib); ddns_refresh_now.store(true); return true;
    };
    auto save = [&](std::string& err) {
        if (!SaveConfigAtomic(config_path, engine.GetConfigForSave(), err)) return false;
        ddns_refresh_now.store(true); return true;
    };
    AdminPipeServer pipe(engine, logger, reload, save);
    if (!pipe.Start(GetEnvW(L"NPC_GUARD_PIPE_SUFFIX"), IsEnvTruthy(L"NPC_GUARD_SANDBOX_MODE"), error)) { engine.ShutdownAndRevoke(); engine.StopEventSubscriptions(); return ExitCode::RuntimeError; }
    Report(SERVICE_RUNNING);
    ULONGLONG next_tick = 0, next_dns = 0, next_summary = GetTickCount64() + 3600000;
    ULONGLONG deferred_deadline = 0;
    ULONGLONG next_save_retry = 0;
    bool save_pending = false;
    auto flush_state = [&]() {
        if (clock_rollback) return false;
        engine.ClearDirtyFlags();
        bool retried = false;
        if (!SaveStateAtomic(state_path, engine.ExportState(QueryUtcEpochSec()), error, &retried)) {
            save_pending = true;
            next_save_retry = GetTickCount64() + 10000;
            engine.SetDegradedReadOnly(true);
            logger.Log(LogLevel::A, "state", error);
            return false;
        }
        const bool recovered = save_pending;
        save_pending = false;
        next_save_retry = 0;
        deferred_deadline = 0;
        if (recovered) engine.SetDegradedReadOnly(false);
        if (retried || recovered) logger.Log(LogLevel::A, "state_recovered", "State save succeeded after retry");
        return true;
    };
    while (WaitForSingleObject(stop_event, 250) == WAIT_TIMEOUT) {
        const ULONGLONG now = GetTickCount64();
        if (now >= next_tick) { const auto current_utc = QueryUtcEpochSec(); const auto current_qpc = QueryQpcNow(); engine.Tick(current_utc, current_qpc); const auto cfg_now = engine.GetConfig(); logger.UpdatePolicy(engine.GetStatus(current_utc, current_qpc).log_level, cfg_now.log_retention_days, cfg_now.log_max_total_mib); next_tick = now + 10000; }
        if (engine.HasDeferredDirty() && deferred_deadline == 0) deferred_deadline = now + 15000;
        if ((save_pending && now >= next_save_retry) || engine.HasUrgentDirty() || (deferred_deadline && now >= deferred_deadline)) {
            flush_state();
        }
        const auto current = engine.GetConfig();
        const bool force_dns = ddns_refresh_now.exchange(false);
        if (!current.ddns_whitelist_domains.empty() && (force_dns || now >= next_dns)) { std::vector<std::string> warnings; const auto entries = ResolveDdnsWhitelist(current.ddns_whitelist_domains, warnings); engine.UpdateDdnsWhitelist(entries, QueryUtcEpochSec(), QueryQpcNow()); for (const auto& warning : warnings) logger.Log(LogLevel::A, "ddns", warning); next_dns = now + static_cast<ULONGLONG>(current.ddns_refresh_seconds) * 1000; }
        if (now >= next_summary) { const auto summary = engine.DrainHourlySummary(); logger.Log(LogLevel::B, "summary", "bans=" + std::to_string(summary.bans_issued) + " cooldowns=" + std::to_string(summary.lockout_cooldowns) + " ambiguous=" + std::to_string(summary.skipped_ambiguous) + " events_4625_enabled_user=" + std::to_string(summary.events_4625_enabled_user) + " events_4740_total=" + std::to_string(summary.events_4740_total) + " slow_bans_total=" + std::to_string(summary.slow_bans_total) + " slow_scan_bans_total=" + std::to_string(summary.slow_scan_bans_total) + " dist_scan_bans_total=" + std::to_string(summary.dist_scan_bans_total) + " scan_storm_active=" + (summary.scan_storm_active ? "true" : "false") + " watched_subnets_count=" + std::to_string(summary.watched_subnets_count)); next_summary = now + 3600000; }
    }
    engine.ShutdownAndRevoke(); pipe.Stop(); engine.StopEventSubscriptions();
    return (!save_pending && !engine.IsDirty()) || flush_state() ? ExitCode::Ok : ExitCode::RuntimeError;
}
void WINAPI ServiceMain(DWORD, wchar_t**) {
    status_handle = RegisterServiceCtrlHandlerExW(L"NpcGuard", Control, nullptr);
    if (!status_handle) return;
    Report(SERVICE_START_PENDING);
    stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stop_event) { Report(SERVICE_STOPPED, GetLastError()); return; }
    service_result = RunDaemon(service_config); CloseHandle(stop_event); stop_event = nullptr;
    Report(SERVICE_STOPPED, service_result == ExitCode::Ok ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR);
}
}

ExitCode RunAsScmService(const std::wstring& path) {
    service_config = path; SERVICE_TABLE_ENTRYW table[] = {{const_cast<wchar_t*>(L"NpcGuard"), ServiceMain}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) return ExitCode::RuntimeError;
    return service_result;
}
ExitCode RunConsoleDaemon(const std::wstring& path) {
    stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr); if (!stop_event) return ExitCode::RuntimeError;
    SetConsoleCtrlHandler(ConsoleControl, TRUE); const auto result = RunDaemon(path); SetConsoleCtrlHandler(ConsoleControl, FALSE);
    CloseHandle(stop_event); stop_event = nullptr; return result;
}
ExitCode InstallWindowsService(const std::wstring& config, bool json) {
    const auto exe = ExecutablePath(); if (exe.empty()) return ExitCode::RuntimeError;
    std::wstring command = L"\"" + exe + L"\" service run"; if (!config.empty()) command += L" --config \"" + config + L"\"";
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!manager) return GetLastError() == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError;
    SC_HANDLE service = CreateServiceW(manager, L"NpcGuard", L"NpcGuard", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!service) { const DWORD err = GetLastError(); CloseServiceHandle(manager); return err == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError; }
    SC_ACTION actions[] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 15000}, {SC_ACTION_RESTART, 60000}};
    SERVICE_FAILURE_ACTIONSW recovery{};
    recovery.dwResetPeriod = 86400;
    recovery.cActions = static_cast<DWORD>(sizeof(actions) / sizeof(actions[0]));
    recovery.lpsaActions = actions;
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &recovery)) {
        const DWORD err = GetLastError();
        DeleteService(service);
        CloseServiceHandle(service); CloseServiceHandle(manager);
        return err == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError;
    }
    CloseServiceHandle(service); CloseServiceHandle(manager); std::cout << (json ? "{\"service_state\":\"installed\"}\n" : "Service installed\n"); return ExitCode::Ok;
}
ExitCode UninstallWindowsService(bool json) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return GetLastError() == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError;
    SC_HANDLE service = OpenServiceW(manager, L"NpcGuard", DELETE);
    if (!service) { const DWORD err = GetLastError(); CloseServiceHandle(manager); return err == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : err == ERROR_SERVICE_DOES_NOT_EXIST ? ExitCode::NotFound : ExitCode::RuntimeError; }
    const bool ok = DeleteService(service) != FALSE; const DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(service); CloseServiceHandle(manager);
    if (!ok) return err == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::RuntimeError;
    std::cout << (json ? "{\"service_state\":\"uninstalled\"}\n" : "Service uninstalled\n"); return ExitCode::Ok;
}
} // namespace npcguard
