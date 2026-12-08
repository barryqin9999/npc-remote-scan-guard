#include "state_store.hpp"

#include <atomic>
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
bool AtomicWrite(const std::wstring& path, const std::string& data, std::string& err) {
    static std::atomic<uint64_t> tmp_seq{0};
    const uint64_t seq = tmp_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    const std::wstring tmp = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(seq);
    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) { err = "CreateFile failed: " + std::to_string(GetLastError()); return false; }
    DWORD written = 0; bool ok = data.size() <= MAXDWORD && WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size() && FlushFileBuffers(f);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    if (!CloseHandle(f) && ok) { ok = false; error = GetLastError(); }
    if (ok && !MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { ok = false; error = GetLastError(); }
    if (!ok) { DeleteFileW(tmp.c_str()); err = "Atomic write failed: " + std::to_string(error); }
    return ok;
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
    num("scan_threshold_count", cfg.scan_threshold_count, 3, 200);
    num("scan_debounce_ms", cfg.scan_debounce_ms, 0, 5000);
    num("scan_ban_hours", cfg.scan_ban_hours, 1, 720);
    if (static_cast<uint64_t>(cfg.scan_ban_hours) > static_cast<uint64_t>(cfg.max_ban_days) * 24) fail("scan_ban_hours");
    if (auto p = Field(root, "scan_guard_enabled")) { if (p->kind != Json::Kind::Bool) fail("scan_guard_enabled"); else cfg.scan_guard_enabled = p->text == "true"; }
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
      << ",\"scan_ban_hours\":" << c.scan_ban_hours << "}";
    return s.str();
}

bool SaveConfigAtomic(const std::wstring& path, const GuardConfig& c, std::string& err) {
    return AtomicWrite(path, SerializeConfigJson(c) + "\n", err);
}

bool SaveStateAtomic(const std::wstring& path, const PersistedState& state, std::string& err) {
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
    s << "]}\n"; return AtomicWrite(path, s.str(), err);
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
    out = std::move(state); return true;
}
} // namespace npcguard
