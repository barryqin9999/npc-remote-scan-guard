#pragma once

#include "../common/types.hpp"

#include <set>
#include <string>
#include <vector>

namespace npcguard {

struct ConnSlotStats {
    bool connected = false;
    uint32_t writer_pid = 0;
    uint64_t qpc_freq = 0;
    uint64_t blocked_total = 0;
    uint64_t allowed_total = 0;
    uint32_t active_protected_conns = 0;
    uint32_t peak_protected_conns = 0;
    uint32_t active_delay_slots = 0;
    uint32_t delay_slot_overflows = 0;
};

struct AttributedConn {
    NormalizedIp visitor_ip{};
    uint64_t conn_generation = 0;
    uint64_t start_qpc = 0;
    uint64_t end_qpc = 0;
    uint16_t target_port = 0;
    uint64_t writer_start_qpc = 0;
};

struct ShortConnEvent : AttributedConn {
    uint16_t local_port = 0;
    uint16_t duration_ms = 0;
};

enum class AttributionResult : uint8_t {
    Matched = 0,
    NoConnMmf = 1,
    NoSlot = 2,
    AmbiguousSlot = 3,
    TornRead = 4,
    No131,
    ZeroPort,
    NonPublicIp,
    NoMatch = NoSlot,
    Ambiguous = AmbiguousSlot,
};

// Single-writer SeqLock publisher for Local\NpcGuardBanSnapshot
class BanSnapshotWriter {
public:
    BanSnapshotWriter() = default;
    ~BanSnapshotWriter();

    BanSnapshotWriter(const BanSnapshotWriter&) = delete;
    BanSnapshotWriter& operator=(const BanSnapshotWriter&) = delete;

    // Creates/opens MMF. Uses SDDL D:P(A;;GA;;;SY)(A;;GA;;;BA) unless suffix is set and non-elevated.
    bool Initialize(const std::wstring& suffix, std::string& err_out);
    void Close() noexcept;

    // Publishes sorted whitelist + bans under SeqLock with release semantics.
    bool Publish(const GuardConfig& config,
                 bool lockout_guard_active,
                 uint64_t now_qpc,
                 const std::vector<CidrEntry>& whitelist,
                 const std::vector<BanRecord>& bans,
                 bool skip_if_revoked = false);

    // Publishes immediate NPC_GUARD_FLAG_REVOKED so npc.exe fails open immediately.
    void PublishRevoked(uint64_t now_qpc) noexcept;

    uint64_t LastSeqLock() const noexcept { return last_seq_; }
    bool IsInitialized() const noexcept { return view_ != nullptr; }

private:
    HANDLE mapping_ = nullptr;
    void* view_ = nullptr;
    uint64_t qpc_freq_ = 0;
    uint64_t last_seq_ = 0;
};

// Read-only bounded SeqLock reader for Local\NpcGuardConnSlots
class ConnSlotsReader {
public:
    ConnSlotsReader() = default;
    ~ConnSlotsReader();

    ConnSlotsReader(const ConnSlotsReader&) = delete;
    ConnSlotsReader& operator=(const ConnSlotsReader&) = delete;

    void SetSuffix(const std::wstring& suffix);
    bool EnsureOpen();
    void Close() noexcept;

    // Reads both alternating slots for local_src_port with bounded 4-retry SeqLock.
    // Returns Matched only when strictly 1 slot matches event_qpc within tolerance.
    AttributionResult LookupUnique(uint16_t local_src_port,
                                   uint64_t event_qpc,
                                   uint64_t tolerance_qpc,
                                   AttributedConn& out,
                                   uint64_t event_131_qpc = 0);

    // Reads atomic counters from ConnSlotsHeader.
    ConnSlotStats ReadStats();
    uint64_t WriterStartQpc() const noexcept;
    bool IsShortRingAvailable() const noexcept;
    void DrainShortConnRing(uint64_t& last_scan_seq, std::vector<ShortConnEvent>& out,
                            uint64_t& overflow_delta);
    void CollectActiveLongSessionIps(uint64_t now_qpc, uint64_t min_duration_qpc,
                                    std::set<NormalizedIp>& out) const;

private:
    bool ReadSlotSeqLock(uint32_t slot_index, NpcGuardConnSlot& out) const noexcept;

    std::wstring suffix_;
    HANDLE mapping_ = nullptr;
    const void* view_ = nullptr;
    size_t region_size_ = 0;
};

} // namespace npcguard
