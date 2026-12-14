#include "pipe_server.hpp"
#include "../storage/state_store.hpp"

#include <sddl.h>
#include <charconv>
#include <sstream>

namespace npcguard {
namespace {
std::string Quote(const std::string& s) { return "\"" + JsonEscape(s) + "\""; }
size_t FindKeyColon(const std::string& json, const char* key) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = 0;
    while ((pos = json.find(needle, pos)) != std::string::npos) {
        size_t after = json.find_first_not_of(" \t\r\n", pos + needle.size());
        if (after != std::string::npos && json[after] == ':') return after;
        pos += needle.size();
    }
    return std::string::npos;
}
std::string StringField(const std::string& json, const char* key) {
    auto pos = FindKeyColon(json, key); if (pos == std::string::npos) return {};
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos || json[pos++] != '"') return {};
    std::string result;
    while (pos < json.size()) { char c = json[pos++]; if (c == '"') return result; if (c == '\\') { if (pos == json.size()) return {}; c = json[pos++]; if (c != '"' && c != '\\' && c != '/') return {}; } result += c; }
    return {};
}
template<class T> T NumberField(const std::string& json, const char* key, T fallback = {}) {
    auto pos = FindKeyColon(json, key); if (pos == std::string::npos) return fallback;
    pos = json.find_first_not_of(" \t\r\n", pos + 1); if (pos == std::string::npos) return fallback;
    T n{}; const auto r = std::from_chars(json.data() + pos, json.data() + json.size(), n);
    return r.ec == std::errc{} ? n : fallback;
}
bool BoolField(const std::string& json, const char* key) {
    auto pos = FindKeyColon(json, key); if (pos == std::string::npos) return false;
    pos = json.find_first_not_of(" \t\r\n", pos + 1); return pos != std::string::npos && json.compare(pos, 4, "true") == 0;
}
std::string ObjectField(const std::string& json, const char* key) {
    auto pos = FindKeyColon(json, key); if (pos == std::string::npos) return {};
    pos = json.find_first_not_of(" \t\r\n", pos + 1);
    if (pos == std::string::npos || json[pos] != '{') return {};
    const size_t start = pos;
    int depth = 0; bool in_str = false;
    for (; pos < json.size(); ++pos) {
        const char c = json[pos];
        if (in_str) { if (c == '\\' && pos + 1 < json.size()) { ++pos; } else if (c == '"') { in_str = false; } continue; }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') ++depth;
        else if (c == '}') { if (--depth == 0) return json.substr(start, pos - start + 1); }
    }
    return {};
}
bool Transfer(HANDLE pipe, void* buffer, DWORD size, bool write) {
    auto* p = static_cast<unsigned char*>(buffer);
    while (size) { DWORD done = 0; BOOL ok = write ? WriteFile(pipe, p, size, &done, nullptr) : ReadFile(pipe, p, size, &done, nullptr); if (!ok || !done) return false; p += done; size -= done; }
    return true;
}
bool ReadFrame(HANDLE pipe, std::string& text) {
    unsigned char header[4]{}; if (!Transfer(pipe, header, 4, false)) return false;
    const uint32_t n = static_cast<uint32_t>(header[0]) | (static_cast<uint32_t>(header[1]) << 8) | (static_cast<uint32_t>(header[2]) << 16) | (static_cast<uint32_t>(header[3]) << 24);
    if (n == 0 || n > 1048576) return false;
    text.resize(n); return Transfer(pipe, text.data(), n, false);
}
bool WriteFrame(HANDLE pipe, const std::string& text) {
    if (text.empty() || text.size() > 1048576) return false;
    const auto n = static_cast<uint32_t>(text.size());
    unsigned char header[4] = {static_cast<unsigned char>(n), static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n >> 16), static_cast<unsigned char>(n >> 24)};
    return Transfer(pipe, header, 4, true) && Transfer(pipe, const_cast<char*>(text.data()), n, true);
}
bool AsyncTransfer(HANDLE pipe, HANDLE stop, void* buffer, DWORD size, bool write) {
    auto* p = static_cast<unsigned char*>(buffer);
    while (size) {
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD done = 0;
        BOOL ok = write ? WriteFile(pipe, p, size, &done, &ov) : ReadFile(pipe, p, size, &done, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            HANDLE events[] = {ov.hEvent, stop};
            if (WaitForMultipleObjects(2, events, FALSE, 3000) == WAIT_OBJECT_0) ok = GetOverlappedResult(pipe, &ov, &done, FALSE);
            else { CancelIoEx(pipe, &ov); GetOverlappedResult(pipe, &ov, &done, TRUE); ok = FALSE; }
        }
        CloseHandle(ov.hEvent);
        if (!ok || !done) return false;
        p += done; size -= done;
    }
    return true;
}
bool AsyncReadFrame(HANDLE pipe, HANDLE stop, std::string& text) {
    unsigned char h[4]{};
    if (!AsyncTransfer(pipe, stop, h, 4, false)) return false;
    const uint32_t n = static_cast<uint32_t>(h[0]) | (static_cast<uint32_t>(h[1]) << 8) | (static_cast<uint32_t>(h[2]) << 16) | (static_cast<uint32_t>(h[3]) << 24);
    if (!n || n > 1048576) return false;
    text.resize(n); return AsyncTransfer(pipe, stop, text.data(), n, false);
}
bool AsyncWriteFrame(HANDLE pipe, HANDLE stop, const std::string& text) {
    if (text.empty() || text.size() > 1048576) return false;
    const auto n = static_cast<uint32_t>(text.size());
    unsigned char h[4] = {static_cast<unsigned char>(n), static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n >> 16), static_cast<unsigned char>(n >> 24)};
    return AsyncTransfer(pipe, stop, h, 4, true) && AsyncTransfer(pipe, stop, const_cast<char*>(text.data()), n, true);
}
std::string List(const std::vector<std::string>& entries) {
    std::string s = "["; for (const auto& e : entries) { if (s.size() > 1) s += ','; s += Quote(e); } return s + ']';
}
PipeResponse Failure(ExitCode code, const std::string& err, const std::string& data = "{}") { return {false, code, err, data}; }
PipeResponse Success(const std::string& data) { return {true, ExitCode::Ok, "", data}; }
}

AdminPipeServer::AdminPipeServer(GuardEngine& engine, GuardLogger& logger, ReloadCallback reload, SaveConfigCallback save)
    : engine_(engine), logger_(logger), on_reload_(std::move(reload)), on_save_cfg_(std::move(save)) {}
AdminPipeServer::~AdminPipeServer() { Stop(); }
bool AdminPipeServer::Start(const std::wstring& suffix, bool sandbox, std::string& err) {
    if (running_.exchange(true)) { err = "Pipe already running"; return false; }
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stop_event_) { running_ = false; err = "Cannot create pipe stop event"; return false; }
    pipe_name_ = L"\\\\.\\pipe\\NpcGuardAdmin" + suffix; has_suffix_ = !suffix.empty(); sandbox_mode_ = sandbox;
    try { worker_ = std::thread(&AdminPipeServer::ServerLoop, this); } catch (...) { running_ = false; CloseHandle(stop_event_); stop_event_ = nullptr; err = "Cannot start pipe thread"; return false; }
    return true;
}
void AdminPipeServer::Stop() noexcept {
    running_ = false;
    if (stop_event_) SetEvent(stop_event_);
    { const std::lock_guard lock(pipe_mutex_); if (active_pipe_ != INVALID_HANDLE_VALUE) CancelIoEx(active_pipe_, nullptr); }
    if (worker_.joinable()) worker_.join();
    if (stop_event_) { CloseHandle(stop_event_); stop_event_ = nullptr; }
}
void AdminPipeServer::ServerLoop() {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const wchar_t* sddl = has_suffix_ ? L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)" : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    const bool secured = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr) != FALSE;
    if (!secured && !has_suffix_) { running_ = false; return; }
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (has_suffix_ ? 0U : FILE_FLAG_FIRST_PIPE_INSTANCE);
    HANDLE pipe = CreateNamedPipeW(pipe_name_.c_str(), open_mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 8, 65536, 65536, 0, secured ? &security : nullptr);
    if (pipe == INVALID_HANDLE_VALUE && has_suffix_ && secured && GetLastError() == ERROR_ACCESS_DENIED)
        pipe = CreateNamedPipeW(pipe_name_.c_str(), open_mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 8, 65536, 65536, 0, nullptr);
    if (pipe != INVALID_HANDLE_VALUE) {
        { const std::lock_guard lock(pipe_mutex_); active_pipe_ = pipe; }
        while (running_) {
            OVERLAPPED ov{}; ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) break;
            BOOL connected = ConnectNamedPipe(pipe, &ov);
            if (!connected) {
                const DWORD error = GetLastError();
                if (error == ERROR_PIPE_CONNECTED) connected = TRUE;
                else if (error == ERROR_IO_PENDING) {
                    HANDLE events[] = {ov.hEvent, stop_event_};
                    if (WaitForMultipleObjects(2, events, FALSE, INFINITE) == WAIT_OBJECT_0) { DWORD done = 0; connected = GetOverlappedResult(pipe, &ov, &done, FALSE); }
                    else { DWORD done = 0; CancelIoEx(pipe, &ov); GetOverlappedResult(pipe, &ov, &done, TRUE); }
                }
            }
            CloseHandle(ov.hEvent);
            if (connected && running_) {
                std::string request;
                if (AsyncReadFrame(pipe, stop_event_, request)) {
                    const PipeResponse response = HandleRequest(request);
                    const std::string body = "{\"ok\":" + std::string(response.ok ? "true" : "false") + ",\"code\":" + std::to_string(static_cast<int>(response.code)) + ",\"error\":" + Quote(response.error) + ",\"data\":" + response.data_json + '}';
                    if (AsyncWriteFrame(pipe, stop_event_, body)) {
                        unsigned char ignored = 0;
                        AsyncTransfer(pipe, stop_event_, &ignored, 1, false);
                    }
                }
            }
            DisconnectNamedPipe(pipe);
        }
        { const std::lock_guard lock(pipe_mutex_); active_pipe_ = INVALID_HANDLE_VALUE; CloseHandle(pipe); }
    }
    if (descriptor) LocalFree(descriptor);
}

PipeResponse AdminPipeServer::HandleRequest(const std::string& json) {
    const std::string cmd = StringField(json, "cmd"); const auto utc = QueryUtcEpochSec(); const auto qpc = QueryQpcNow();
    if (engine_.IsDegradedReadOnly() && (cmd == "unban" || cmd == "mode" || cmd == "whitelist.add" || cmd == "whitelist.remove" || cmd == "config.update" || cmd == "config.reload")) return Failure(ExitCode::DegradedReadOnly, "Read-only degraded mode");
    if (cmd == "status") {
        const auto x = engine_.GetStatus(utc, qpc); const auto c = engine_.GetConfig(); std::ostringstream s;
        s << "{\"mode\":" << Quote(ModeToString(x.mode)) << ",\"uptime_sec\":" << x.uptime_sec << ",\"lockout_guard_active\":" << (x.lockout_guard_active ? "true" : "false")
          << ",\"lockout_guard_until_utc\":" << Quote(FormatUtcIso8601(x.lockout_guard_until_utc)) << ",\"active_bans\":" << x.active_bans << ",\"whitelist_count\":" << x.whitelist_count
          << ",\"mmf_ban_seq\":" << x.mmf_ban_seq << ",\"npc_pid\":" << x.npc_pid << ",\"npc_blocked_total\":" << x.npc_blocked_total << ",\"npc_allowed_total\":" << x.npc_allowed_total
          << ",\"npc_active_conns\":" << x.npc_active_conns << ",\"npc_peak_conns\":" << x.npc_peak_conns << ",\"events_131_total\":" << x.events_131_total
          << ",\"events_140_total\":" << x.events_140_total << ",\"events_4740_total\":" << x.events_4740_total << ",\"events_4625_enabled_user\":" << x.events_4625_enabled_user
          << ",\"skipped_ambiguous\":" << x.skipped_ambiguous << ",\"log_level\":" << Quote(LogLevelToString(x.log_level)) << ",\"diag_until_utc\":" << Quote(FormatUtcIso8601(x.diag_until_utc))
          << ",\"private_commit_bytes\":" << x.private_commit_bytes << ",\"degraded_read_only\":" << (x.degraded_read_only ? "true" : "false")
          << ",\"micro_delay_enabled\":" << (c.micro_delay_enabled ? "true" : "false")
          << ",\"micro_delay_min_ms\":" << c.micro_delay_min_ms << ",\"micro_delay_max_ms\":" << c.micro_delay_max_ms
          << ",\"micro_delay_max_slots\":" << c.micro_delay_max_slots << ",\"active_delay_slots\":" << x.active_delay_slots
          << ",\"delay_slot_overflows\":" << x.delay_slot_overflows << ",\"scan_guard_enabled\":" << (c.scan_guard_enabled ? "true" : "false")
          << ",\"scan_short_conn_max_ms\":" << c.scan_short_conn_max_ms << ",\"scan_window_seconds\":" << c.scan_window_seconds
          << ",\"scan_threshold_count\":" << c.scan_threshold_count << ",\"scan_debounce_ms\":" << c.scan_debounce_ms
          << ",\"scan_ban_hours\":" << c.scan_ban_hours << ",\"short_conn_total\":" << x.short_conn_total
          << ",\"short_conn_ring_overflows\":" << x.short_conn_ring_overflows << ",\"scan_bans_total\":" << x.scan_bans_total
          << ",\"scan_would_ban_total\":" << x.scan_would_ban_total
          << ",\"slow_bans_total\":" << x.slow_bans_total << ",\"slow_scan_bans_total\":" << x.slow_scan_bans_total
          << ",\"dist_scan_bans_total\":" << x.dist_scan_bans_total << ",\"scan_storm_active\":" << (x.scan_storm_active ? "true" : "false")
          << ",\"watched_subnets_count\":" << x.watched_subnets_count << '}'; return Success(s.str());
    }
    if (cmd == "bans.list") {
        const auto bans = engine_.ListActiveBans(utc, qpc); std::ostringstream s; s << "{\"bans\":[";
        for (size_t i = 0; i < bans.size(); ++i) { const auto& b = bans[i]; if (i) s << ','; s << "{\"ip\":" << Quote(FormatNormalizedIp(b.ip)) << ",\"family\":" << static_cast<unsigned>(b.ip.family) << ",\"level\":" << b.level << ",\"strike_count\":" << b.strike_count << ",\"banned_at_utc\":" << Quote(FormatUtcIso8601(b.banned_at_utc)) << ",\"expires_at_utc\":" << Quote(FormatUtcIso8601(b.expires_at_utc)) << ",\"is_lockout_cooldown\":" << (b.is_lockout_cooldown ? "true" : "false") << '}'; } s << "]}"; return Success(s.str());
    }
    if (cmd == "unban") { const auto text = StringField(json, "ip"); NormalizedIp ip; if (!ParseNormalizedIp(text, ip)) return Failure(ExitCode::InvalidArgsOrConfig, "Invalid IP"); const bool removed = engine_.UnbanIp(ip, utc, qpc); const auto data = "{\"ip\":" + Quote(text) + ",\"removed\":" + (removed ? "true}" : "false}"); return removed ? Success(data) : Failure(ExitCode::NotFound, "Ban not found", data); }
    if (cmd == "whitelist.list" || cmd == "whitelist.add" || cmd == "whitelist.remove") {
        if (cmd != "whitelist.list") { const auto entry = StringField(json, "entry"); CidrEntry cidr; if (!ParseCidr(entry, cidr)) return Failure(ExitCode::InvalidArgsOrConfig, "Invalid CIDR"); std::string err;
            if (cmd == "whitelist.add") { if (!engine_.AddStaticWhitelist(entry, utc, qpc, err)) return Failure(ExitCode::InvalidArgsOrConfig, err); }
            else if (!engine_.RemoveStaticWhitelist(entry, utc, qpc)) return Failure(ExitCode::NotFound, "Whitelist entry not found");
            if (on_save_cfg_ && !on_save_cfg_(err)) return Failure(ExitCode::RuntimeError, err);
        }
        std::vector<std::string> stat, ddns; engine_.GetWhitelistSnapshot(stat, ddns); return Success("{\"static_entries\":" + List(stat) + ",\"ddns_entries\":" + List(ddns) + '}');
    }
    if (cmd == "mode") { const auto mode = StringField(json, "mode"); if (mode != "observe" && mode != "enforce") return Failure(ExitCode::InvalidArgsOrConfig, "Invalid mode"); const auto current = mode == "observe" ? GuardMode::Observe : GuardMode::Enforce; const auto previous = engine_.SetMode(current, utc, qpc); std::string err; if (on_save_cfg_ && !on_save_cfg_(err)) return Failure(ExitCode::RuntimeError, err); return Success("{\"previous_mode\":" + Quote(ModeToString(previous)) + ",\"current_mode\":" + Quote(mode) + '}'); }
    if (cmd == "config.get") { return Success(SerializeConfigJson(engine_.GetConfig())); }
    if (cmd == "config.update") {
        const auto args_obj = ObjectField(json, "args");
        if (args_obj.empty()) return Failure(ExitCode::InvalidArgsOrConfig, "Missing args object");
        GuardConfig next_cfg = engine_.GetConfig();
        const auto res = ValidateConfigJsonObject(args_obj, next_cfg);
        if (!res.valid) return Failure(ExitCode::InvalidArgsOrConfig, res.errors.empty() ? "Invalid config" : res.errors.front());
        if (engine_.IsDegradedReadOnly()) return Failure(ExitCode::DegradedReadOnly, "Read-only degraded mode");
        std::string err;
        engine_.SetConfigSaveCandidate(&next_cfg);
        const bool saved = on_save_cfg_ && on_save_cfg_(err);
        engine_.SetConfigSaveCandidate(nullptr);
        if (!saved) return Failure(ExitCode::RuntimeError, err.empty() ? "Config save unavailable" : err);
        engine_.ApplyConfig(next_cfg);
        const auto status_now = engine_.GetStatus(utc, qpc);
        logger_.UpdatePolicy(status_now.log_level, next_cfg.log_retention_days, next_cfg.log_max_total_mib);
        engine_.PublishSnapshotNow();
        return Success(SerializeConfigJson(engine_.GetConfig()));
    }
    if (cmd == "config.reload") { std::string err; if (!on_reload_ || !on_reload_(err)) return Failure(ExitCode::InvalidArgsOrConfig, err); engine_.PublishSnapshotNow(); const auto cfg = engine_.GetConfig(); return Success("{\"reloaded\":true,\"mode\":" + Quote(ModeToString(cfg.mode)) + ",\"log_level\":" + Quote(LogLevelToString(cfg.log_level)) + '}'); }
    if (cmd == "diag.start") { auto minutes = NumberField<uint32_t>(json, "minutes"); LogLevel level{}; int64_t until = 0; if (minutes < 1 || minutes > 120 || !engine_.StartDiag(minutes, utc, level, until)) return Failure(ExitCode::InvalidArgsOrConfig, "Invalid minutes"); const auto cfg = engine_.GetConfig(); logger_.UpdatePolicy(level, cfg.log_retention_days, cfg.log_max_total_mib); return Success("{\"log_level\":" + Quote(LogLevelToString(level)) + ",\"diag_until_utc\":" + Quote(FormatUtcIso8601(until)) + '}'); }
    if (cmd == "diag.stop") { const auto level = engine_.StopDiag(); const auto cfg = engine_.GetConfig(); logger_.UpdatePolicy(level, cfg.log_retention_days, cfg.log_max_total_mib); return Success("{\"log_level\":" + Quote(LogLevelToString(level)) + '}'); }
    if (cmd == "test.inject" && sandbox_mode_) { const auto event = StringField(json, "event"); const auto id = StringField(json, "activity_id"); const auto record = NumberField<uint64_t>(json, "record_id"); const auto when = NumberField<int64_t>(json, "now_utc"); const auto tick = NumberField<uint64_t>(json, "event_qpc");
        if (event == "131") engine_.OnEvent131(id, static_cast<uint16_t>(NumberField<uint32_t>(json, "local_port")), tick, record);
        else if (event == "140") engine_.OnEvent140(id, tick, when, record);
        else if (event == "21" || event == "25") engine_.OnEventSessionSuccess(id, tick, when, record);
        else if (event == "4740") engine_.OnEvent4740(StringField(json, "username"), when, tick, record, NumberField<int64_t>(json, "event_utc"));
        else if (event == "4625") engine_.OnEvent4625(StringField(json, "username"), NumberField<uint32_t>(json, "sub_status"), BoolField(json, "enabled_user"), when, tick, record, NumberField<uint32_t>(json, "status"), NumberField<int64_t>(json, "event_utc"));
        else if (event == "tick") engine_.Tick(when, tick); else return Failure(ExitCode::InvalidArgsOrConfig, "Invalid event"); return Success("{\"injected\":true}"); }
    return Failure(ExitCode::InvalidArgsOrConfig, "Unknown command");
}

ExitCode SendPipeRequest(const std::wstring& suffix, const std::string& request, std::string& response, std::string& err) {
    const auto name = L"\\\\.\\pipe\\NpcGuardAdmin" + suffix;
    const ULONGLONG deadline = GetTickCount64() + 3000;
    HANDLE pipe = INVALID_HANDLE_VALUE; DWORD error = 0;
    do { pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr); if (pipe != INVALID_HANDLE_VALUE) break; error = GetLastError(); if (error == ERROR_ACCESS_DENIED) { err = "Pipe access denied"; return ExitCode::AccessDenied; }
        if (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND) break;
        if (error == ERROR_FILE_NOT_FOUND) break;
        const auto now = GetTickCount64(); if (now >= deadline || !WaitNamedPipeW(name.c_str(), static_cast<DWORD>(deadline - now))) { error = GetLastError(); break; }
    } while (GetTickCount64() < deadline);
    if (pipe == INVALID_HANDLE_VALUE) { err = "Pipe unavailable: " + std::to_string(error); return error == ERROR_ACCESS_DENIED ? ExitCode::AccessDenied : ExitCode::ServiceUnavailable; }
    const bool ok = WriteFrame(pipe, request) && ReadFrame(pipe, response); error = ok ? ERROR_SUCCESS : GetLastError(); CloseHandle(pipe);
    if (!ok) { err = "Pipe I/O failed: " + std::to_string(error); return ExitCode::RuntimeError; } return ExitCode::Ok;
}
} // namespace npcguard
