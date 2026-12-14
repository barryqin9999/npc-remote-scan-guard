#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "../../../contracts/mmf_contract.h"

namespace npcguard {

enum class ExitCode : int {
    Ok = 0,
    RuntimeError = 1,
    InvalidArgsOrConfig = 2,
    AccessDenied = 3,
    ServiceUnavailable = 4,
    NotFound = 5,
    DegradedReadOnly = 6,
};

enum class GuardMode : uint8_t {
    Observe = 0,
    Enforce = 1,
};

enum class LogLevel : uint8_t {
    A = 0,
    B = 1,
    C = 2,
};

struct NormalizedIp {
    uint8_t family = NPC_GUARD_AF_NONE; // 4 or 6
    std::array<uint8_t, 16> bytes{};    // network byte order; IPv4 in [0..3], [4..15]=0

    bool valid() const noexcept {
        return family == NPC_GUARD_AF_IPV4 || family == NPC_GUARD_AF_IPV6;
    }

    bool operator==(const NormalizedIp& o) const noexcept {
        return family == o.family && bytes == o.bytes;
    }

    bool operator<(const NormalizedIp& o) const noexcept {
        if (family != o.family) return family < o.family;
        return std::memcmp(bytes.data(), o.bytes.data(), 16) < 0;
    }
};

struct CidrEntry {
    NormalizedIp ip{};
    uint8_t prefix_len = 0; // 0..32 (IPv4), 0..128 (IPv6)

    bool operator==(const CidrEntry& o) const noexcept {
        return ip == o.ip && prefix_len == o.prefix_len;
    }

    bool operator<(const CidrEntry& o) const noexcept {
        if (!(ip == o.ip)) return ip < o.ip;
        return prefix_len < o.prefix_len;
    }
};

struct GuardConfig {
    GuardMode mode = GuardMode::Observe;
    std::vector<uint16_t> protected_ports = {3389};
    LogLevel log_level = LogLevel::A;
    uint32_t log_retention_days = 30;
    uint32_t log_max_total_mib = 32;
    uint32_t threshold_strikes = 5;
    uint32_t strike_window_minutes = 10;
    uint32_t debounce_seconds = 3;
    uint32_t first_ban_hours = 24;
    uint32_t second_ban_days = 7;
    uint32_t max_ban_days = 90;
    uint32_t recurrence_window_hours = 168;
    uint32_t lockout_guard_minutes = 30;
    std::vector<std::string> static_whitelist;
    std::vector<std::string> ddns_whitelist_domains;
    uint32_t ddns_refresh_seconds = 90;
    bool micro_delay_enabled = false;
    uint32_t micro_delay_min_ms = 250;
    uint32_t micro_delay_max_ms = 400;
    uint32_t micro_delay_max_slots = 12;
    bool scan_guard_enabled = false;
    uint32_t scan_short_conn_max_ms = 3000;
    uint32_t scan_window_seconds = 60;
    uint32_t scan_threshold_count = 4;
    uint32_t scan_debounce_ms = 250;
    uint32_t scan_ban_hours = 24;
    bool slow_auth_guard_enabled = true;
    uint32_t slow_auth_window_hours = 24;
    uint32_t slow_auth_threshold_strikes = 5;
    uint32_t slow_auth_ban_hours = 24;
    bool slow_scan_guard_enabled = true;
    uint32_t slow_scan_window_hours = 24;
    uint32_t slow_scan_threshold_count = 3;
    uint32_t slow_scan_ban_hours = 24;
    uint32_t slow_scan_grace_ms = 5000;
    bool dist_scan_guard_enabled = true;
    uint32_t dist_subnet_window_minutes = 30;
    uint32_t dist_subnet_unique_ips = 3;
    uint32_t dist_subnet_watch_hours = 24;
    uint32_t dist_subnet_ban_hours = 24;
    uint32_t dist_storm_window_seconds = 60;
    uint32_t dist_storm_unique_ips = 10;
    uint32_t dist_storm_hold_minutes = 15;
    uint32_t dist_storm_ip_threshold = 2;
};

struct BanRecord {
    NormalizedIp ip{};
    uint32_t level = 1;               // 1=24h, 2=7d, 3+=90d (0 if lockout cooldown only)
    uint32_t strike_count = 0;
    int64_t banned_at_utc = 0;        // Unix epoch seconds
    int64_t expires_at_utc = 0;       // Unix epoch seconds
    uint64_t expire_qpc = 0;          // QPC tick deadline
    bool is_lockout_cooldown = false;
};

struct RecurrenceRecord {
    NormalizedIp ip{};
    uint32_t level = 0;
    int64_t window_until_utc = 0;     // Unix epoch seconds
};

struct StatusSnapshot {
    GuardMode mode = GuardMode::Observe;
    uint64_t uptime_sec = 0;
    bool lockout_guard_active = false;
    int64_t lockout_guard_until_utc = 0;
    uint32_t active_bans = 0;
    uint32_t whitelist_count = 0;
    uint64_t mmf_ban_seq = 0;
    uint32_t npc_pid = 0;
    uint64_t npc_blocked_total = 0;
    uint64_t npc_allowed_total = 0;
    uint32_t npc_active_conns = 0;
    uint32_t npc_peak_conns = 0;
    uint64_t events_131_total = 0;
    uint64_t events_140_total = 0;
    uint64_t events_4740_total = 0;
    uint64_t events_4625_enabled_user = 0;
    uint64_t skipped_ambiguous = 0;
    LogLevel log_level = LogLevel::A;
    int64_t diag_until_utc = 0;
    uint64_t private_commit_bytes = 0;
    bool degraded_read_only = false;
    uint32_t active_delay_slots = 0;
    uint32_t delay_slot_overflows = 0;
    uint64_t short_conn_total = 0;
    uint64_t short_conn_ring_overflows = 0;
    uint64_t scan_bans_total = 0;
    uint64_t scan_would_ban_total = 0;
};

constexpr size_t kMaxSlowAuthIps = 4096;
constexpr size_t kMaxSlowTimestampsPerIp = 16;
constexpr size_t kMaxSlowScanIps = 4096;
constexpr size_t kMaxDistSubnetBuckets = 2048;
constexpr size_t kMaxDistSubnetIpsPerBucket = 16;
constexpr size_t kMaxWatchedScanSubnets = 1024;
constexpr size_t kMaxDistStormIps = 4096;

struct PersistedState {
    uint32_t version = 1;
    int64_t saved_at_utc = 0;
    uint64_t rdp_last_record_id = 0;
    uint64_t sec_last_record_id = 0;
    int64_t lockout_guard_until_utc = 0;
    std::vector<BanRecord> active_bans;
    std::vector<RecurrenceRecord> recurrences;
    std::map<std::string, std::vector<int64_t>> slow_auth_strikes;
    std::map<std::string, std::vector<int64_t>> slow_scan_pulses;
    std::map<std::string, int64_t> watched_scan_subnets;
};

// Utility functions implemented in common/types.cpp
uint64_t QueryQpcNow() noexcept;
uint64_t QueryQpcFreq() noexcept;
int64_t QueryUtcEpochSec() noexcept;
std::string FormatUtcIso8601(int64_t epoch_sec);
std::string JsonEscape(std::string_view s);
std::wstring GetEnvW(const wchar_t* name);
bool IsEnvTruthy(const wchar_t* name);

bool ParseNormalizedIp(std::string_view text, NormalizedIp& out);
std::string FormatNormalizedIp(const NormalizedIp& ip);
bool ParseCidr(std::string_view text, CidrEntry& out);
std::string FormatCidr(const CidrEntry& cidr);
bool IsPublicBannableIp(const NormalizedIp& ip) noexcept;
bool CidrMatches(const CidrEntry& cidr, const NormalizedIp& ip) noexcept;

const char* ModeToString(GuardMode m) noexcept;
const char* LogLevelToString(LogLevel l) noexcept;
bool ParseLogLevel(std::string_view s, LogLevel& out) noexcept;
uint64_t QueryOwnPrivateCommitBytes() noexcept;

} // namespace npcguard
