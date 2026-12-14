#include "state_store.hpp"

#include <atomic>
#include <algorithm>
#include <charconv>
#include <map>
#include <sstream>

namespace npcguard {
namespace {
struct Json {
    enum class Kind { Null, Bool, Number, String, Array, Object } kind = Kind::Null;
    std::string text;
    std::vector<Json> array;
    std::map<std::string, Json> object;
};
class Parser {
public:
    explicit Parser(const std::string& input) : s_(input) {}
    bool Parse(Json& out) { return Value(out, 0) && (Space(), pos_ == s_.size()); }
private:
    void Space() { while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\n' || s_[pos_] == '\r' || s_[pos_] == '\t')) ++pos_; }
    bool String(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_++] != '"') return false;
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c < 32) return false;
            if (c != '\\') { out.push_back(static_cast<char>(c)); continue; }
            if (pos_ == s_.size()) return false;
            char e = s_[pos_++];
            switch (e) {
            case '"': case '\\': case '/': out.push_back(e); break;
            case 'b': out.push_back('\b'); break; case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break; case 'r': out.push_back('\r'); break; case 't': out.push_back('\t'); break;
            default: return false;
            }
        }
        return false;
    }
    bool Value(Json& out, int depth) {
        if (depth > 64) return false;
        Space(); if (pos_ == s_.size()) return false;
        const char c = s_[pos_];
        if (c == '"') { out.kind = Json::Kind::String; return String(out.text); }
        if (c == '{' || c == '[') {
            ++pos_; out.kind = c == '{' ? Json::Kind::Object : Json::Kind::Array;
            Space(); const char end = c == '{' ? '}' : ']';
            if (pos_ < s_.size() && s_[pos_] == end) { ++pos_; return true; }
            for (;;) {
                std::string key; Json v;
                if (c == '{') { Space(); if (!String(key)) return false; Space(); if (pos_ == s_.size() || s_[pos_++] != ':') return false; }
                if (!Value(v, depth + 1)) return false;
                if (c == '{') { if (!out.object.emplace(key, std::move(v)).second) return false; }
                else out.array.push_back(std::move(v));
                Space(); if (pos_ == s_.size()) return false;
                char next = s_[pos_++]; if (next == end) return true; if (next != ',') return false;
            }
        }
        for (const char* literal : {"true", "false", "null"}) {
            const size_t n = std::strlen(literal);
            if (s_.compare(pos_, n, literal) == 0) { pos_ += n; out.text = literal; out.kind = n == 4 && literal[0] == 'n' ? Json::Kind::Null : Json::Kind::Bool; return true; }
        }
        const size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ == s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
        if (s_[pos_] == '0') ++pos_; else while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        out.kind = Json::Kind::Number; out.text = s_.substr(start, pos_ - start); return true;
    }
    const std::string& s_; size_t pos_ = 0;
};
const Json* Field(const Json& j, const char* name) {
    auto i = j.object.find(name); return i == j.object.end() ? nullptr : &i->second;
}
template<class T> bool Number(const Json* j, T& value) {
    if (!j || j->kind != Json::Kind::Number) return false;
    const auto r = std::from_chars(j->text.data(), j->text.data() + j->text.size(), value);
    return r.ec == std::errc{} && r.ptr == j->text.data() + j->text.size();
}
bool ReadFileText(const std::wstring& path, std::string& text, DWORD& error) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
    LARGE_INTEGER size{}; bool ok = GetFileSizeEx(f, &size) && size.QuadPart >= 0 && size.QuadPart <= 16777216;
    if (ok) { text.resize(static_cast<size_t>(size.QuadPart)); DWORD got = 0; ok = ReadFile(f, text.data(), static_cast<DWORD>(text.size()), &got, nullptr) && got == text.size(); }
    error = ok ? ERROR_SUCCESS : GetLastError(); CloseHandle(f); return ok;
}
bool AtomicWrite(const std::wstring& path, const std::string& data, std::string& err, bool* out_retried) {
    if (out_retried) *out_retried = false;
    static std::atomic<uint64_t> tmp_seq{0};
    const auto seq = tmp_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    const std::wstring tmp = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(seq);
    constexpr DWORD delays[] = {50, 150, 300};
    DWORD error = ERROR_SUCCESS;
    for (size_t attempt = 0; attempt <= 3; ++attempt) {
        HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        bool ok = f != INVALID_HANDLE_VALUE;
        if (!ok) error = GetLastError();
        if (ok) {
            DWORD written = 0;
            if (data.size() > MAXDWORD) { ok = false; error = ERROR_FILE_TOO_LARGE; }
            else if (!WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) || written != data.size()) { ok = false; error = GetLastError(); }
            else if (!FlushFileBuffers(f)) { ok = false; error = GetLastError(); }
            if (!CloseHandle(f) && ok) { ok = false; error = GetLastError(); }
            if (ok && !MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { ok = false; error = GetLastError(); }
            if (!ok) DeleteFileW(tmp.c_str());
        }
        if (ok) { if (out_retried) *out_retried = attempt != 0; return true; }
        if (attempt == 3 || (error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION)) break;
        Sleep(delays[attempt]);
    }
    err = "Atomic write failed: " + std::to_string(error); return false;
}
std::string Quote(const std::string& s) { return "\"" + JsonEscape(s) + "\""; }
std::string Strings(const std::vector<std::string>& v) {
    std::string s = "["; for (const auto& x : v) { if (s.size() > 1) s += ','; s += Quote(x); } return s + ']';
}
bool ReadStrings(const Json* j, std::vector<std::string>& out) {
    if (!j || j->kind != Json::Kind::Array) return false;
    std::vector<std::string> v; for (const auto& x : j->array) { if (x.kind != Json::Kind::String) return false; v.push_back(x.text); } out = std::move(v); return true;
}
}

ConfigValidationResult ValidateConfigJsonObject(const std::string& text, GuardConfig& base_and_out_cfg) {
    ConfigValidationResult result; Json root;
    if (!Parser(text).Parse(root) || root.kind != Json::Kind::Object) { result.errors.push_back("Invalid JSON object"); return result; }
    GuardConfig cfg = base_and_out_cfg;
    auto fail = [&](const char* name) { result.errors.push_back(std::string("Invalid field: ") + name); };
    if (auto p = Field(root, "mode")) { if (p->kind != Json::Kind::String || (p->text != "observe" && p->text != "enforce")) fail("mode"); else cfg.mode = p->text == "enforce" ? GuardMode::Enforce : GuardMode::Observe; }
    if (auto p = Field(root, "log_level")) { if (p->kind != Json::Kind::String || !ParseLogLevel(p->text, cfg.log_level)) fail("log_level"); }
    if (auto p = Field(root, "protected_ports")) {
        if (p->kind != Json::Kind::Array || p->array.empty()) fail("protected_ports"); else { cfg.protected_ports.clear(); for (const auto& x : p->array) { uint32_t port = 0; if (!Number(&x, port) || port == 0 || port > 65535) fail("protected_ports"); else cfg.protected_ports.push_back(static_cast<uint16_t>(port)); } }
    }
    auto num = [&](const char* name, uint32_t& target, uint32_t min, uint32_t max) { if (auto p = Field(root, name)) { uint32_t v = 0; if (!Number(p, v) || v < min || v > max) fail(name); else target = v; } };
    num("log_retention_days", cfg.log_retention_days, 1, 36500); num("log_max_total_mib", cfg.log_max_total_mib, 1, 1048576);
    num("threshold_strikes", cfg.threshold_strikes, 1, 1000000); num("strike_window_minutes", cfg.strike_window_minutes, 1, 525600);
    num("debounce_seconds", cfg.debounce_seconds, 0, 86400); num("first_ban_hours", cfg.first_ban_hours, 1, 876000);
    num("second_ban_days", cfg.second_ban_days, 1, 36500); num("max_ban_days", cfg.max_ban_days, 1, 36500);
    num("recurrence_window_hours", cfg.recurrence_window_hours, 1, 876000); num("lockout_guard_minutes", cfg.lockout_guard_minutes, 1, 525600);
    num("ddns_refresh_seconds", cfg.ddns_refresh_seconds, 1, 31536000); num("micro_delay_min_ms", cfg.micro_delay_min_ms, 0, 2000);
    num("micro_delay_max_ms", cfg.micro_delay_max_ms, 0, 2000); num("micro_delay_max_slots", cfg.micro_delay_max_slots, 0, 32);
    num("scan_short_conn_max_ms", cfg.scan_short_conn_max_ms, 100, 60000);
    num("scan_window_seconds", cfg.scan_window_seconds, 10, 3600);
    num("scan_threshold_count", cfg.scan_threshold_count, 2, 200);
    num("scan_debounce_ms", cfg.scan_debounce_ms, 0, 5000);
    num("scan_ban_hours", cfg.scan_ban_hours, 1, 720);
    if (static_cast<uint64_t>(cfg.scan_ban_hours) > static_cast<uint64_t>(cfg.max_ban_days) * 24) fail("scan_ban_hours");
    if (auto p = Field(root, "scan_guard_enabled")) { if (p->kind != Json::Kind::Bool) fail("scan_guard_enabled"); else cfg.scan_guard_enabled = p->text == "true"; }
    num("slow_auth_window_hours", cfg.slow_auth_window_hours, 1, 720);
    num("slow_auth_threshold_strikes", cfg.slow_auth_threshold_strikes, 2, 1000);
    num("slow_auth_ban_hours", cfg.slow_auth_ban_hours, 1, 720);
    num("slow_scan_window_hours", cfg.slow_scan_window_hours, 1, 720);
    num("slow_scan_threshold_count", cfg.slow_scan_threshold_count, 2, 100);
    num("slow_scan_ban_hours", cfg.slow_scan_ban_hours, 1, 720);
    num("slow_scan_grace_ms", cfg.slow_scan_grace_ms, 0, 30000);
    num("dist_subnet_window_minutes", cfg.dist_subnet_window_minutes, 1, 1440);
    num("dist_subnet_unique_ips", cfg.dist_subnet_unique_ips, 2, 64);
    num("dist_subnet_watch_hours", cfg.dist_subnet_watch_hours, 1, 168);
    num("dist_subnet_ban_hours", cfg.dist_subnet_ban_hours, 1, 720);
    num("dist_storm_window_seconds", cfg.dist_storm_window_seconds, 10, 600);
    num("dist_storm_unique_ips", cfg.dist_storm_unique_ips, 3, 500);
    num("dist_storm_hold_minutes", cfg.dist_storm_hold_minutes, 1, 120);
    num("dist_storm_ip_threshold", cfg.dist_storm_ip_threshold, 1, 10);
    if (auto p = Field(root, "slow_auth_guard_enabled")) { if (p->kind != Json::Kind::Bool) fail("slow_auth_guard_enabled"); else cfg.slow_auth_guard_enabled = p->text == "true"; }
    if (auto p = Field(root, "slow_scan_guard_enabled")) { if (p->kind != Json::Kind::Bool) fail("slow_scan_guard_enabled"); else cfg.slow_scan_guard_enabled = p->text == "true"; }
    if (auto p = Field(root, "dist_scan_guard_enabled")) { if (p->kind != Json::Kind::Bool) fail("dist_scan_guard_enabled"); else cfg.dist_scan_guard_enabled = p->text == "true"; }
    if (static_cast<uint64_t>(cfg.slow_auth_ban_hours) > static_cast<uint64_t>(cfg.max_ban_days) * 24) fail("slow_auth_ban_hours");
    if (static_cast<uint64_t>(cfg.slow_scan_ban_hours) > static_cast<uint64_t>(cfg.max_ban_days) * 24) fail("slow_scan_ban_hours");
    if (static_cast<uint64_t>(cfg.dist_subnet_ban_hours) > static_cast<uint64_t>(cfg.max_ban_days) * 24) fail("dist_subnet_ban_hours");
    if (cfg.micro_delay_min_ms > cfg.micro_delay_max_ms) fail("micro_delay_min_ms");
    if (auto p = Field(root, "micro_delay_enabled")) { if (p->kind != Json::Kind::Bool) fail("micro_delay_enabled"); else cfg.micro_delay_enabled = p->text == "true"; }
    if (auto p = Field(root, "static_whitelist")) { if (!ReadStrings(p, cfg.static_whitelist)) fail("static_whitelist"); else for (const auto& entry : cfg.static_whitelist) { CidrEntry cidr; if (!ParseCidr(entry, cidr)) fail("static_whitelist"); } }
    if (auto p = Field(root, "ddns_whitelist_domains")) { if (!ReadStrings(p, cfg.ddns_whitelist_domains)) fail("ddns_whitelist_domains"); else for (const auto& domain : cfg.ddns_whitelist_domains) if (domain.empty()) fail("ddns_whitelist_domains"); }
    result.valid = result.errors.empty(); if (result.valid) base_and_out_cfg = std::move(cfg); return result;
}

ConfigValidationResult LoadAndValidateConfig(const std::wstring& path, GuardConfig& out_cfg) {
    ConfigValidationResult result; std::string text; DWORD error = 0;
    if (!ReadFileText(path, text, error)) { result.errors.push_back("Cannot read config: " + std::to_string(error)); return result; }
    GuardConfig defaults;
    result = ValidateConfigJsonObject(text, defaults);
    if (result.valid) out_cfg = std::move(defaults);
    return result;
}

std::string SerializeConfigJson(const GuardConfig& c) {
    std::ostringstream s; s << "{\"mode\":" << Quote(ModeToString(c.mode)) << ",\"protected_ports\":[";
    for (size_t i = 0; i < c.protected_ports.size(); ++i) { if (i) s << ','; s << c.protected_ports[i]; }
    s << "],\"log_level\":" << Quote(LogLevelToString(c.log_level))
      << ",\"log_retention_days\":" << c.log_retention_days << ",\"log_max_total_mib\":" << c.log_max_total_mib
      << ",\"threshold_strikes\":" << c.threshold_strikes << ",\"strike_window_minutes\":" << c.strike_window_minutes
      << ",\"debounce_seconds\":" << c.debounce_seconds << ",\"first_ban_hours\":" << c.first_ban_hours
      << ",\"second_ban_days\":" << c.second_ban_days << ",\"max_ban_days\":" << c.max_ban_days
      << ",\"recurrence_window_hours\":" << c.recurrence_window_hours << ",\"lockout_guard_minutes\":" << c.lockout_guard_minutes
      << ",\"static_whitelist\":" << Strings(c.static_whitelist) << ",\"ddns_whitelist_domains\":" << Strings(c.ddns_whitelist_domains)
      << ",\"ddns_refresh_seconds\":" << c.ddns_refresh_seconds << ",\"micro_delay_enabled\":" << (c.micro_delay_enabled ? "true" : "false")
      << ",\"micro_delay_min_ms\":" << c.micro_delay_min_ms << ",\"micro_delay_max_ms\":" << c.micro_delay_max_ms
      << ",\"micro_delay_max_slots\":" << c.micro_delay_max_slots
      << ",\"scan_guard_enabled\":" << (c.scan_guard_enabled ? "true" : "false")
      << ",\"scan_short_conn_max_ms\":" << c.scan_short_conn_max_ms
      << ",\"scan_window_seconds\":" << c.scan_window_seconds
      << ",\"scan_threshold_count\":" << c.scan_threshold_count
      << ",\"scan_debounce_ms\":" << c.scan_debounce_ms
      << ",\"scan_ban_hours\":" << c.scan_ban_hours
      << ",\"slow_auth_guard_enabled\":" << (c.slow_auth_guard_enabled ? "true" : "false")
      << ",\"slow_auth_window_hours\":" << c.slow_auth_window_hours
      << ",\"slow_auth_threshold_strikes\":" << c.slow_auth_threshold_strikes
      << ",\"slow_auth_ban_hours\":" << c.slow_auth_ban_hours
      << ",\"slow_scan_guard_enabled\":" << (c.slow_scan_guard_enabled ? "true" : "false")
      << ",\"slow_scan_window_hours\":" << c.slow_scan_window_hours
      << ",\"slow_scan_threshold_count\":" << c.slow_scan_threshold_count
      << ",\"slow_scan_ban_hours\":" << c.slow_scan_ban_hours
      << ",\"slow_scan_grace_ms\":" << c.slow_scan_grace_ms
      << ",\"dist_scan_guard_enabled\":" << (c.dist_scan_guard_enabled ? "true" : "false")
      << ",\"dist_subnet_window_minutes\":" << c.dist_subnet_window_minutes
      << ",\"dist_subnet_unique_ips\":" << c.dist_subnet_unique_ips
      << ",\"dist_subnet_watch_hours\":" << c.dist_subnet_watch_hours
      << ",\"dist_subnet_ban_hours\":" << c.dist_subnet_ban_hours
      << ",\"dist_storm_window_seconds\":" << c.dist_storm_window_seconds
      << ",\"dist_storm_unique_ips\":" << c.dist_storm_unique_ips
      << ",\"dist_storm_hold_minutes\":" << c.dist_storm_hold_minutes
      << ",\"dist_storm_ip_threshold\":" << c.dist_storm_ip_threshold << "}";
    return s.str();
}

bool SaveConfigAtomic(const std::wstring& path, const GuardConfig& c, std::string& err, bool* out_retried) {
    return AtomicWrite(path, SerializeConfigJson(c) + "\n", err, out_retried);
}

bool SaveStateAtomic(const std::wstring& path, const PersistedState& state, std::string& err, bool* out_retried) {
    std::ostringstream s; s << "{\"version\":" << state.version << ",\"saved_at_utc\":" << state.saved_at_utc
      << ",\"rdp_last_record_id\":" << state.rdp_last_record_id << ",\"sec_last_record_id\":" << state.sec_last_record_id
      << ",\"lockout_guard_until_utc\":" << state.lockout_guard_until_utc << ",\"active_bans\":[";
    for (size_t i = 0; i < state.active_bans.size(); ++i) { const auto& b = state.active_bans[i]; if (i) s << ',';
        s << "{\"ip\":" << Quote(FormatNormalizedIp(b.ip)) << ",\"level\":" << b.level << ",\"strike_count\":" << b.strike_count
          << ",\"banned_at_utc\":" << b.banned_at_utc << ",\"expires_at_utc\":" << b.expires_at_utc
          << ",\"expire_qpc\":" << b.expire_qpc << ",\"is_lockout_cooldown\":" << (b.is_lockout_cooldown ? "true" : "false") << '}'; }
    s << "],\"recurrences\":[";
    for (size_t i = 0; i < state.recurrences.size(); ++i) { const auto& r = state.recurrences[i]; if (i) s << ',';
        s << "{\"ip\":" << Quote(FormatNormalizedIp(r.ip)) << ",\"level\":" << r.level << ",\"window_until_utc\":" << r.window_until_utc << '}'; }
    s << "]";
    auto write_times = [&](const char* name, const auto& entries, size_t limit) {
        std::vector<std::pair<std::string, std::vector<int64_t>>> sorted(entries.begin(), entries.end());
        for (auto& entry : sorted) { std::sort(entry.second.begin(), entry.second.end()); if (entry.second.size() > 1000) entry.second.erase(entry.second.begin(), entry.second.end() - 1000); }
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return (a.second.empty() ? INT64_MIN : a.second.back()) > (b.second.empty() ? INT64_MIN : b.second.back()); });
        s << ",\"" << name << "\":{"; size_t count = 0;
        for (const auto& entry : sorted) { if (count == limit) break; if (count++) s << ','; s << Quote(entry.first) << ":["; for (size_t i = 0; i < entry.second.size(); ++i) { if (i) s << ','; s << entry.second[i]; } s << ']'; } s << '}';
    };
    write_times("slow_auth_strikes", state.slow_auth_strikes, kMaxSlowAuthIps);
    write_times("slow_scan_pulses", state.slow_scan_pulses, kMaxSlowScanIps);
    std::vector<std::pair<std::string, int64_t>> watched(state.watched_scan_subnets.begin(), state.watched_scan_subnets.end());
    std::sort(watched.begin(), watched.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    s << ",\"watched_scan_subnets\":{"; size_t count = 0;
    for (const auto& entry : watched) { if (count == kMaxWatchedScanSubnets) break; if (count++) s << ','; s << Quote(entry.first) << ':' << entry.second; }
    s << "}}\n"; return AtomicWrite(path, s.str(), err, out_retried);
}

bool LoadState(const std::wstring& path, PersistedState& out, bool& existed, std::string& err) {
    std::string text; DWORD error = 0; existed = false;
    if (!ReadFileText(path, text, error)) { if (error == ERROR_FILE_NOT_FOUND) return true; err = "Cannot read state: " + std::to_string(error); return false; }
    existed = true; Json j; PersistedState state;
    if (!Parser(text).Parse(j) || j.kind != Json::Kind::Object || !Number(Field(j, "version"), state.version) || state.version != 1 ||
        !Number(Field(j, "saved_at_utc"), state.saved_at_utc) || !Number(Field(j, "rdp_last_record_id"), state.rdp_last_record_id) ||
        !Number(Field(j, "sec_last_record_id"), state.sec_last_record_id) || !Number(Field(j, "lockout_guard_until_utc"), state.lockout_guard_until_utc)) { err = "Invalid state header"; return false; }
    auto bans = Field(j, "active_bans"); auto rec = Field(j, "recurrences");
    if (!bans || bans->kind != Json::Kind::Array || !rec || rec->kind != Json::Kind::Array) { err = "Invalid state arrays"; return false; }
    for (const auto& item : bans->array) { BanRecord b; const auto ip = Field(item, "ip"); const auto cooldown = Field(item, "is_lockout_cooldown");
        if (item.kind != Json::Kind::Object || !ip || ip->kind != Json::Kind::String || !ParseNormalizedIp(ip->text, b.ip) ||
            !Number(Field(item, "level"), b.level) || !Number(Field(item, "strike_count"), b.strike_count) ||
            !Number(Field(item, "banned_at_utc"), b.banned_at_utc) || !Number(Field(item, "expires_at_utc"), b.expires_at_utc) ||
            !cooldown || cooldown->kind != Json::Kind::Bool) { err = "Invalid ban"; return false; }
        if (auto qpc = Field(item, "expire_qpc")) { if (!Number(qpc, b.expire_qpc)) { err = "Invalid ban deadline"; return false; } }
        b.is_lockout_cooldown = cooldown->text == "true"; state.active_bans.push_back(b);
    }
    for (const auto& item : rec->array) { RecurrenceRecord r; const auto ip = Field(item, "ip");
        if (item.kind != Json::Kind::Object || !ip || ip->kind != Json::Kind::String || !ParseNormalizedIp(ip->text, r.ip) ||
            !Number(Field(item, "level"), r.level) || !Number(Field(item, "window_until_utc"), r.window_until_utc)) { err = "Invalid recurrence"; return false; }
        state.recurrences.push_back(r);
    }
    auto read_times = [&](const char* name, auto& entries) {
        const auto* field = Field(j, name); if (!field) return true;
        if (field->kind != Json::Kind::Object) return false;
        for (const auto& entry : field->object) {
            if (entry.second.kind != Json::Kind::Array) return false;
            std::vector<int64_t> times; for (const auto& value : entry.second.array) { int64_t t = 0; if (!Number(&value, t)) return false; times.push_back(t); }
            entries.emplace(entry.first, std::move(times));
        }
        return true;
    };
    if (!read_times("slow_auth_strikes", state.slow_auth_strikes) || !read_times("slow_scan_pulses", state.slow_scan_pulses)) { err = "Invalid slow state"; return false; }
    if (const auto* watched = Field(j, "watched_scan_subnets")) {
        if (watched->kind != Json::Kind::Object) { err = "Invalid watched subnets"; return false; }
        for (const auto& entry : watched->object) { int64_t expiry = 0; if (!Number(&entry.second, expiry)) { err = "Invalid subnet expiry"; return false; } state.watched_scan_subnets.emplace(entry.first, expiry); }
    }
    out = std::move(state); return true;
}
} // namespace npcguard
