#pragma once

#include "../common/types.hpp"
#include "mmf_manager.hpp"

#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace npcguard {

struct EngineEventCallback {
    std::function<void(LogLevel level, const std::string& category, const std::string& msg)> on_log;
    std::function<void()> on_state_dirty;
};

struct GuardStatus : StatusSnapshot {
    uint64_t slow_bans_total = 0;
    uint64_t slow_scan_bans_total = 0;
    uint64_t dist_scan_bans_total = 0;
    bool scan_storm_active = false;
    uint32_t watched_subnets_count = 0;
};

struct HourlySummary {
    uint64_t bans_issued = 0;
    uint64_t lockout_cooldowns = 0;
    uint64_t skipped_ambiguous = 0;
    uint64_t events_4625_enabled_user = 0;
    uint64_t events_4740_total = 0;
    std::vector<std::pair<std::string, uint64_t>> top_unauth_ips;
    uint64_t slow_bans_total = 0;
    uint64_t slow_scan_bans_total = 0;
    uint64_t dist_scan_bans_total = 0;
    bool scan_storm_active = false;
    uint32_t watched_subnets_count = 0;
};

class GuardEngine {
public:
    GuardEngine(BanSnapshotWriter& ban_writer, ConnSlotsReader& conn_reader);
    ~GuardEngine();

    GuardEngine(const GuardEngine&) = delete;
    GuardEngine& operator=(const GuardEngine&) = delete;

    void SetCallbacks(EngineEventCallback cb);
    void ApplyConfig(const GuardConfig& cfg);
    GuardConfig GetConfig() const;

    // Restore persisted state at startup (with UTC clock rollback check).
    bool RestoreState(const PersistedState& state, int64_t now_utc, uint64_t now_qpc);
    PersistedState ExportState(int64_t now_utc) const;

    // Start/Stop real Windows Event Log subscriptions (RdpCoreTS 131/140, Security 4740/4625).
    bool StartEventSubscriptions(bool disable_wevt, std::string& err_out);
    void StopEventSubscriptions() noexcept;

    // Deterministic event ingestion entry points (used by both EvtSubscribe callbacks & sandbox tests).
    void OnEvent131(const std::string& activity_id, uint16_t local_src_port,
                    uint64_t event_qpc, uint64_t record_id);
    void OnEvent140(const std::string& activity_id, uint64_t event_qpc,
                    int64_t now_utc, uint64_t record_id);
    void OnEventSessionSuccess(const std::string& activity_id, uint64_t event_qpc,
                               int64_t now_utc, uint64_t record_id);
    void OnEvent139(const std::string& remote_ip, uint64_t record_id);
    void OnEvent4740(const std::string& username, int64_t now_utc,
                     uint64_t now_qpc, uint64_t record_id, int64_t event_utc = 0);
    void OnEvent4625(const std::string& username, uint32_t sub_status,
                     bool is_enabled_local_user, int64_t now_utc,
                     uint64_t now_qpc, uint64_t record_id, uint32_t status = 0,
                     int64_t event_utc = 0);

    // Periodic maintenance: expire bans/lockout/diag, refresh MMF heartbeat, retry WEVT if degraded.
    void Tick(int64_t now_utc, uint64_t now_qpc);

    // Admin/CLI operations (thread-safe).
    GuardStatus GetStatus(int64_t now_utc, uint64_t now_qpc) const;
    bool IsDirty() const;
    bool HasUrgentDirty() const;
    bool HasDeferredDirty() const;
    // Take the flags before exporting state so concurrent changes remain pending.
    void ClearDirtyFlags();
    void PublishSnapshotNow();
    void ShutdownAndRevoke();
    void SetConfigSaveCandidate(const GuardConfig* cfg);
    GuardConfig GetConfigForSave() const;
    std::vector<BanRecord> ListActiveBans(int64_t now_utc, uint64_t now_qpc);
    bool UnbanIp(const NormalizedIp& ip, int64_t now_utc, uint64_t now_qpc);
    GuardMode SetMode(GuardMode new_mode, int64_t now_utc, uint64_t now_qpc);
    bool AddStaticWhitelist(const std::string& entry, int64_t now_utc, uint64_t now_qpc, std::string& err_out);
    bool RemoveStaticWhitelist(const std::string& entry, int64_t now_utc, uint64_t now_qpc);
    void UpdateDdnsWhitelist(const std::vector<CidrEntry>& resolved, int64_t now_utc, uint64_t now_qpc);
    void GetWhitelistSnapshot(std::vector<std::string>& static_out, std::vector<std::string>& ddns_out) const;
    bool StartDiag(uint32_t minutes, int64_t now_utc, LogLevel& active_level_out, int64_t& until_utc_out);
    LogLevel StopDiag();
    HourlySummary DrainHourlySummary();
    bool IsDegradedReadOnly() const noexcept;
    void SetDegradedReadOnly(bool degraded) noexcept;

    // Publish current snapshot immediately.
    bool PublishSnapshotLocked(int64_t now_utc, uint64_t now_qpc, bool skip_if_revoked = false);

private:
    struct ActivityEntry {
        std::string activity_id;
        uint16_t local_src_port = 0;
        uint64_t event_qpc = 0;
    };

    struct StrikeState {
        std::deque<uint64_t> strike_qpcs;
        uint64_t last_debounce_start_qpc = 0;
        bool has_debounce = false;
    };

    struct ScanPulse {
        uint64_t qpc;
        uint64_t conn_generation;
    };

    struct SlowScanPulse {
        int64_t utc;
        ScanPulse pulse;
    };

    struct PendingSlowScan {
        NormalizedIp ip{};
        ScanPulse pulse{};
        int64_t utc = 0;
        uint64_t settle_qpc = 0;
    };

    enum class ScanDefense { Burst, Slow, Subnet, Storm };

    struct ScanBanEvidence {
        std::vector<ScanPulse> burst;
        std::vector<SlowScanPulse> slow;
        std::vector<ScanPulse> subnet;
        std::optional<RecurrenceRecord> previous_recurrence;
        ScanDefense defense = ScanDefense::Burst;
        size_t threshold = 0;
    };

    using DistIpEvidence = std::map<NormalizedIp, std::vector<ScanPulse>>;

    bool TickScanLocked(int64_t now_utc, uint64_t now_qpc);
    void RecordSlowScanSampleLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                    int64_t utc, int64_t now_utc, uint64_t now_qpc);
    void EnqueuePendingSlowScanLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                      int64_t utc, int64_t now_utc, uint64_t now_qpc);
    void SettlePendingSlowScansLocked(int64_t now_utc, uint64_t now_qpc);
    bool IsSessionVerifiedLocked(const NormalizedIp& ip, uint64_t now_qpc) const noexcept;
    void StartScanTimer();
    static void CALLBACK ScanTimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER);
    void TrackConnWriterLocked(uint64_t writer_start_qpc);
    bool RemoveScanPulseLocked(const NormalizedIp& ip, uint64_t conn_generation,
                               int64_t now_utc, uint64_t now_qpc);
    bool RecordDistributedScanLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                     const std::set<NormalizedIp>& long_sessions,
                                     int64_t now_utc, uint64_t now_qpc);
    void ExpireStormLocked(uint64_t now_qpc);
    void IssueScanBanLocked(const NormalizedIp& ip, ScanDefense defense, uint32_t count,
                            size_t threshold, int64_t now_utc, uint64_t now_qpc,
                            const std::vector<ScanPulse>& subnet_evidence = {});
    bool IsBannedLocked(const NormalizedIp& ip, int64_t now_utc, uint64_t now_qpc) const;
    BanRecord ApplyBanLocked(const NormalizedIp& ip, uint32_t count, int64_t first_ban_seconds,
                             int64_t now_utc, uint64_t now_qpc);
    bool IsWhitelistedLocked(const NormalizedIp& ip) const noexcept;
    void RebuildWhitelistLocked();
    void PruneExpiredLocked(int64_t now_utc, uint64_t now_qpc);
    void ActivateLockoutGuardLocked(int64_t event_utc, int64_t now_utc, uint64_t now_qpc,
                                    const std::string& reason);
    void RecordStrikeLocked(const NormalizedIp& ip, uint64_t event_qpc, int64_t now_utc);
    void EmitLog(LogLevel level, const std::string& category, const std::string& msg) const;
    bool AdvanceCursorLocked(uint64_t record_id, uint64_t& cursor);
    void MarkUrgentDirtyLocked();
    void MarkDeferredDirtyLocked();
    void NotifyDeferredIfDueLocked(uint64_t now_qpc);
    uint32_t CountWatchedSubnetsLocked(int64_t now_utc) const;

    static DWORD WINAPI RdpEventCallback(DWORD action, PVOID context, HANDLE event_handle);
    static DWORD WINAPI SecEventCallback(DWORD action, PVOID context, HANDLE event_handle);
    static DWORD WINAPI LsmEventCallback(DWORD action, PVOID context, HANDLE event_handle);
    void HandleRdpEventHandle(HANDLE event_handle);
    void HandleSecEventHandle(HANDLE event_handle);
    void HandleLsmEventHandle(HANDLE event_handle);

    BanSnapshotWriter& ban_writer_;
    ConnSlotsReader& conn_reader_;
    mutable std::mutex mu_;

    GuardConfig config_{};
    bool config_loaded_ = false;
    GuardConfig save_candidate_{};
    bool has_save_candidate_ = false;
    bool shutting_down_ = false;
    EngineEventCallback callbacks_{};
    uint64_t start_qpc_ = 0;
    uint64_t qpc_freq_ = 0;
    bool degraded_read_only_ = false;

    // Fixed-size ring buffer for ActivityID -> (local_src_port, event_qpc)
    static constexpr size_t kActivityRingCapacity = 4096;
    std::vector<ActivityEntry> activity_ring_;
    size_t activity_ring_head_ = 0;
    std::unordered_map<std::string, size_t> activity_index_;

    // Recent conn_generation dedup ring (at most 1 strike per TCP connection)
    static constexpr size_t kConnDedupCapacity = 8192;
    std::deque<uint64_t> seen_conn_gen_order_;
    std::unordered_map<uint64_t, uint64_t> seen_conn_gens_;

    // Per-IP strike windows, active bans, recurrence windows
    std::map<NormalizedIp, StrikeState> strikes_;
    std::map<NormalizedIp, BanRecord> bans_;
    std::map<NormalizedIp, RecurrenceRecord> recurrences_;

    std::map<NormalizedIp, std::vector<int64_t>> slow_auth_strikes_;
    std::map<NormalizedIp, std::vector<SlowScanPulse>> slow_scan_pulses_;
    static constexpr size_t kMaxPendingSlowScans = 4096;
    std::deque<PendingSlowScan> pending_slow_scans_;
    std::set<uint64_t> pending_slow_conn_gens_;
    uint64_t pending_slow_overflows_ = 0;
    std::map<NormalizedIp, uint64_t> session_verified_until_qpc_;
    std::map<NormalizedIp, std::vector<ScanPulse>> scan_pulses_;
    std::map<NormalizedIp, DistIpEvidence> dist_subnet_buckets_;
    std::map<NormalizedIp, int64_t> watched_scan_subnets_;
    DistIpEvidence dist_storm_ips_;
    uint64_t scan_storm_until_qpc_ = 0;
    std::map<NormalizedIp, ScanBanEvidence> scan_ban_evidence_;
    std::deque<uint64_t> recent_short_conn_order_;
    std::set<uint64_t> recent_short_conns_;
    uint64_t conn_writer_start_qpc_ = 0;
    uint64_t last_scan_seq_ = 0;
    bool warned_short_ring_unavailable_ = false;
    PTP_TIMER scan_timer_ = nullptr;
    uint64_t short_conn_total_ = 0;
    uint64_t short_conn_ring_overflows_ = 0;
    uint64_t scan_bans_total_ = 0;
    uint64_t scan_would_ban_total_ = 0;
    uint64_t slow_bans_total_ = 0;
    uint64_t slow_scan_bans_total_ = 0;
    uint64_t dist_scan_bans_total_ = 0;
    uint64_t hourly_slow_bans_ = 0;
    uint64_t hourly_slow_scan_bans_ = 0;
    uint64_t hourly_dist_scan_bans_ = 0;

    // Whitelists
    std::vector<CidrEntry> static_wl_parsed_;
    std::vector<CidrEntry> ddns_wl_parsed_;
    std::vector<CidrEntry> merged_wl_;
    uint64_t last_snapshot_qpc_ = 0;

    // Lockout guard
    int64_t lockout_guard_until_utc_ = 0;
    uint64_t lockout_guard_until_qpc_ = 0;

    // Diag timer
    int64_t diag_until_utc_ = 0;

    // Cursors & telemetry
    uint64_t rdp_last_record_id_ = 0;
    uint64_t sec_last_record_id_ = 0;
    bool urgent_dirty_ = false;
    bool deferred_dirty_ = false;
    uint64_t deferred_notify_qpc_ = 0;
    uint64_t events_131_total_ = 0;
    uint64_t events_140_total_ = 0;
    uint64_t events_4740_total_ = 0;
    uint64_t events_4625_enabled_user_ = 0;
    uint64_t skipped_ambiguous_ = 0;
    uint64_t hourly_bans_issued_ = 0;
    uint64_t hourly_lockout_cooldowns_ = 0;
    uint64_t hourly_skipped_ambiguous_ = 0;
    uint64_t hourly_4625_enabled_user_ = 0;
    uint64_t hourly_4740_total_ = 0;
    std::unordered_map<std::string, uint64_t> unauth_scan_counts_;

    // WEVT handles
    HANDLE rdp_sub_ = nullptr;
    HANDLE sec_sub_ = nullptr;
    HANDLE lsm_sub_ = nullptr;
    bool wevt_disabled_ = false;
    uint32_t wevt_retry_count_ = 0;
    uint64_t wevt_next_retry_qpc_ = 0;
};

} // namespace npcguard
