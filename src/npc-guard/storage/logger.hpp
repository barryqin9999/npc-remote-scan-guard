#pragma once

#include "../common/types.hpp"

#include <mutex>
#include <string>

namespace npcguard {

// Three-tier A/B/C logger with zero periodic idle disk writes and 30d / 32MiB dual-bound cleaner.
class GuardLogger {
public:
    GuardLogger() = default;
    ~GuardLogger() = default;

    void Initialize(const std::wstring& log_dir, LogLevel level,
                    uint32_t retention_days, uint32_t max_total_mib);
    void UpdatePolicy(LogLevel level, uint32_t retention_days, uint32_t max_total_mib);

    // Writes a single structured log line if event_level <= active_level.
    // Never writes on idle; runs retention cleanup opportunistically when writing.
    void Log(LogLevel event_level, const std::string& category, const std::string& message);

    // Explicit cleanup pass (strictly own npc-guard-*.log files, skips reparse points).
    void EnforceRetention();

private:
    void EnforceRetentionLocked();

    mutable std::mutex mu_;
    std::wstring log_dir_;
    LogLevel active_level_ = LogLevel::A;
    uint32_t retention_days_ = 30;
    uint32_t max_total_mib_ = 32;
    uint64_t writes_since_cleanup_ = 0;
};

} // namespace npcguard
