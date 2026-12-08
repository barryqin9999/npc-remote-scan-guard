#include "mmf_manager.hpp"

#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <immintrin.h>
#include <mutex>

#pragma comment(lib, "advapi32.lib")

namespace npcguard {
namespace detail {

std::mutex ban_snapshot_mutex;

} // namespace detail
namespace {

constexpr wchar_t kMappingSddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
constexpr uint64_t kLeaseSeconds = 60;
static_assert(std::atomic_ref<uint32_t>::is_always_lock_free);
static_assert(std::atomic_ref<uint64_t>::is_always_lock_free);

bool IsElevated() noexcept {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const BOOL ok = ::GetTokenInformation(token, TokenElevation, &elevation,
                                          sizeof(elevation), &size);
    ::CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

template <typename T>
T ReadShared(const T& value) noexcept {
    // Loads are lock-free and do not write to the read-only mapping.
    return std::atomic_ref<T>(const_cast<T&>(value)).load(std::memory_order_acquire);
}

uint64_t BeginWrite(std::atomic_ref<uint64_t> seq) noexcept {
    // An existing mapping can retain an odd sequence after its writer dies.
    // Keep it odd until the new payload is fully committed.
    const uint64_t odd = seq.load(std::memory_order_relaxed) | 1ULL;
    seq.store(odd, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_release);
    return odd;
}

uint64_t CommitWrite(std::atomic_ref<uint64_t> seq, uint64_t odd) noexcept {
    std::atomic_thread_fence(std::memory_order_release);
    const uint64_t even = odd + 1;
    seq.store(even, std::memory_order_release);
    return even;
}

bool MatchesEvent(const NpcGuardConnSlot& slot, uint64_t event_qpc,
                  uint64_t tolerance_qpc) noexcept {
    return slot.state != NPC_GUARD_CONN_EMPTY &&
           (slot.addr_family == NPC_GUARD_AF_IPV4 || slot.addr_family == NPC_GUARD_AF_IPV6) &&
           slot.conn_generation >= 1 && slot.start_qpc <= event_qpc &&
           (slot.end_qpc == 0 || event_qpc <= slot.end_qpc ||
            event_qpc - slot.end_qpc <= tolerance_qpc);
}

} // namespace

BanSnapshotWriter::~BanSnapshotWriter() { Close(); }

bool BanSnapshotWriter::Initialize(const std::wstring& suffix, std::string& err_out) {
    Close();
    err_out.clear();
    const std::wstring name = NPC_GUARD_BAN_MMF_NAME_W + suffix;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if ((suffix.empty() || IsElevated()) &&
        !::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kMappingSddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        err_out = "Ban snapshot SDDL conversion failed (" + std::to_string(::GetLastError()) + ")";
        return false;
    }

    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    ::SetLastError(ERROR_SUCCESS);
    mapping_ = ::CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0,
                                   NPC_GUARD_BAN_MMF_SIZE, name.c_str());
    const DWORD create_error = ::GetLastError();
    if (descriptor) ::LocalFree(descriptor);
    if (!mapping_) {
        err_out = "CreateFileMappingW for ban snapshot failed (" + std::to_string(create_error) + ")";
        return false;
    }

    view_ = ::MapViewOfFile(mapping_, FILE_MAP_WRITE, 0, 0, NPC_GUARD_BAN_MMF_SIZE);
    if (!view_) {
        const DWORD error = ::GetLastError();
        Close();
        err_out = "MapViewOfFile for ban snapshot failed (" + std::to_string(error) + ")";
        return false;
    }

    auto& header = *static_cast<NpcGuardBanSnapshotHeader*>(view_);
    qpc_freq_ = QueryQpcFreq();
    if (create_error != ERROR_ALREADY_EXISTS) {
        header = {};
        header.schema_version = NPC_GUARD_SCHEMA_VERSION;
        header.whitelist_offset = NPC_GUARD_WHITELIST_OFFSET;
        header.ban_offset = NPC_GUARD_BAN_OFFSET;
        header.qpc_freq = qpc_freq_;
        header.lease_qpc = qpc_freq_ * kLeaseSeconds;
        header.magic = NPC_GUARD_BAN_MAGIC;
    } else if (header.magic != NPC_GUARD_BAN_MAGIC ||
               header.schema_version != NPC_GUARD_SCHEMA_VERSION ||
               header.whitelist_offset != NPC_GUARD_WHITELIST_OFFSET ||
               header.ban_offset != NPC_GUARD_BAN_OFFSET) {
        Close();
        err_out = "Existing ban snapshot has an incompatible header";
        return false;
    }
    last_seq_ = ReadShared(header.seq_lock);
    return true;
}

void BanSnapshotWriter::Close() noexcept {
    if (view_) ::UnmapViewOfFile(view_);
    if (mapping_) ::CloseHandle(mapping_);
    view_ = nullptr;
    mapping_ = nullptr;
    qpc_freq_ = 0;
    last_seq_ = 0;
}

bool BanSnapshotWriter::Publish(GuardMode mode, bool lockout_guard_active,
                                uint64_t now_qpc, const std::vector<CidrEntry>& whitelist,
                                const std::vector<BanRecord>& bans) {
    if (!view_) return false;

    // Do the allocation and sorting before making the sequence odd.
    std::vector<CidrEntry> sorted_whitelist = whitelist;
    std::sort(sorted_whitelist.begin(), sorted_whitelist.end());
    const size_t whitelist_count = std::min<size_t>(sorted_whitelist.size(), NPC_GUARD_MAX_WHITELIST);

    std::vector<const BanRecord*> sorted_bans;
    sorted_bans.reserve(bans.size());
    for (const auto& ban : bans) {
        if (now_qpc < ban.expire_qpc) sorted_bans.push_back(&ban);
    }
    std::sort(sorted_bans.begin(), sorted_bans.end(),
              [](const BanRecord* lhs, const BanRecord* rhs) { return lhs->ip < rhs->ip; });
    const size_t ban_count = std::min<size_t>(sorted_bans.size(), NPC_GUARD_MAX_BANS);

    const std::lock_guard lock(detail::ban_snapshot_mutex);
    auto& header = *static_cast<NpcGuardBanSnapshotHeader*>(view_);
    auto* bytes = static_cast<unsigned char*>(view_);
    auto* whitelist_entries = reinterpret_cast<NpcGuardWhitelistEntry*>(bytes + NPC_GUARD_WHITELIST_OFFSET);
    auto* ban_entries = reinterpret_cast<NpcGuardBanEntry*>(bytes + NPC_GUARD_BAN_OFFSET);
    std::atomic_ref<uint64_t> seq(header.seq_lock);
    const uint64_t odd = BeginWrite(seq);

    for (size_t i = 0; i < whitelist_count; ++i) {
        const auto& cidr = sorted_whitelist[i];
        NpcGuardWhitelistEntry entry{};
        entry.addr_family = cidr.ip.family;
        entry.prefix_len = cidr.prefix_len;
        std::copy(cidr.ip.bytes.begin(), cidr.ip.bytes.end(), entry.ip);
        whitelist_entries[i] = entry;
    }
    for (size_t i = 0; i < ban_count; ++i) {
        const auto& ban = *sorted_bans[i];
        NpcGuardBanEntry entry{};
        entry.addr_family = ban.ip.family;
        std::copy(ban.ip.bytes.begin(), ban.ip.bytes.end(), entry.ip);
        entry.expire_qpc = ban.expire_qpc;
        ban_entries[i] = entry;
    }
    header.flags = static_cast<uint16_t>((mode == GuardMode::Enforce ? NPC_GUARD_FLAG_ENFORCE : 0u) |
                                       (lockout_guard_active ? NPC_GUARD_FLAG_LOCKOUT_GUARD : 0u));
    header.publish_qpc = now_qpc;
    header.lease_qpc = qpc_freq_ * kLeaseSeconds;
    header.qpc_freq = qpc_freq_;
    header.whitelist_count = static_cast<uint32_t>(whitelist_count);
    header.ban_count = static_cast<uint32_t>(ban_count);
    last_seq_ = CommitWrite(seq, odd);
    return true;
}

void BanSnapshotWriter::PublishRevoked(uint64_t now_qpc) noexcept {
    if (!view_) return;
    const std::lock_guard lock(detail::ban_snapshot_mutex);
    auto& header = *static_cast<NpcGuardBanSnapshotHeader*>(view_);
    std::atomic_ref<uint64_t> seq(header.seq_lock);
    const uint64_t odd = BeginWrite(seq);
    header.flags = NPC_GUARD_FLAG_REVOKED;
    header.publish_qpc = now_qpc;
    header.ban_count = 0;
    last_seq_ = CommitWrite(seq, odd);
}

ConnSlotsReader::~ConnSlotsReader() { Close(); }

void ConnSlotsReader::SetSuffix(const std::wstring& suffix) {
    if (suffix_ == suffix) return;
    Close();
    suffix_ = suffix;
}

bool ConnSlotsReader::EnsureOpen() {
    if (view_) return true;
    const std::wstring name = NPC_GUARD_CONN_MMF_NAME_W + suffix_;
    mapping_ = ::OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str());
    if (!mapping_) return false;

    view_ = ::MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, NPC_GUARD_CONN_MMF_SIZE);
    if (!view_) {
        Close();
        return false;
    }
    const auto& header = *static_cast<const NpcGuardConnSlotsHeader*>(view_);
    if (ReadShared(header.magic) != NPC_GUARD_CONN_MAGIC ||
        header.schema_version != NPC_GUARD_SCHEMA_VERSION ||
        header.slots_per_port != NPC_GUARD_SLOTS_PER_PORT ||
        header.slot_size != sizeof(NpcGuardConnSlot)) {
        Close();
        return false;
    }
    return true;
}

void ConnSlotsReader::Close() noexcept {
    if (view_) ::UnmapViewOfFile(view_);
    if (mapping_) ::CloseHandle(mapping_);
    view_ = nullptr;
    mapping_ = nullptr;
}

bool ConnSlotsReader::ReadSlotSeqLock(uint32_t slot_index, NpcGuardConnSlot& out) const noexcept {
    const auto* bytes = static_cast<const unsigned char*>(view_);
    const auto* slots = reinterpret_cast<const NpcGuardConnSlot*>(bytes + NPC_GUARD_CONN_SLOTS_OFFSET);
    const auto& slot = slots[slot_index];
    const auto* source = reinterpret_cast<const volatile unsigned char*>(&slot);

    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        const uint64_t first = ReadShared(slot.seq_lock);
        if ((first & 1ULL) == 0) {
            NpcGuardConnSlot copy{};
            copy.seq_lock = first;
            auto* destination = reinterpret_cast<unsigned char*>(&copy);
            for (size_t i = sizeof(copy.seq_lock); i < sizeof(copy); ++i) {
                destination[i] = source[i];
            }
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint64_t second = ReadShared(slot.seq_lock);
            if (first == second && (second & 1ULL) == 0) {
                out = copy;
                return true;
            }
        }
        _mm_pause();
    }
    return false;
}

AttributionResult ConnSlotsReader::LookupUnique(uint16_t local_src_port, uint64_t event_qpc,
                                                uint64_t tolerance_qpc, AttributedConn& out) {
    out = {};
    if (!EnsureOpen()) return AttributionResult::NoConnMmf;

    const uint32_t first_index = static_cast<uint32_t>(local_src_port) * NPC_GUARD_SLOTS_PER_PORT;
    NpcGuardConnSlot first{};
    NpcGuardConnSlot second{};
    if (!ReadSlotSeqLock(first_index, first) || !ReadSlotSeqLock(first_index + 1, second)) {
        return AttributionResult::TornRead;
    }
    const bool first_matches = MatchesEvent(first, event_qpc, tolerance_qpc);
    const bool second_matches = MatchesEvent(second, event_qpc, tolerance_qpc);
    if (first_matches && second_matches) return AttributionResult::Ambiguous;
    if (!first_matches && !second_matches) return AttributionResult::NoMatch;

    const auto& match = first_matches ? first : second;
    out.visitor_ip.family = match.addr_family;
    std::copy_n(match.visitor_ip, out.visitor_ip.bytes.size(), out.visitor_ip.bytes.begin());
    out.conn_generation = match.conn_generation;
    out.start_qpc = match.start_qpc;
    out.end_qpc = match.end_qpc;
    out.target_port = match.target_port;
    return AttributionResult::Matched;
}

ConnSlotStats ConnSlotsReader::ReadStats() {
    ConnSlotStats stats{};
    if (!EnsureOpen()) return stats;

    const auto& header = *static_cast<const NpcGuardConnSlotsHeader*>(view_);
    stats.connected = true;
    stats.writer_pid = ReadShared(header.writer_pid);
    stats.qpc_freq = ReadShared(header.qpc_freq);
    stats.blocked_total = ReadShared(header.blocked_total);
    stats.allowed_total = ReadShared(header.allowed_total);
    stats.active_protected_conns = ReadShared(header.active_protected_conns);
    stats.peak_protected_conns = ReadShared(header.peak_protected_conns);
    stats.active_delay_slots = ReadShared(header.active_delay_slots);
    stats.delay_slot_overflows = ReadShared(header.delay_slot_overflows);
    return stats;
}

} // namespace npcguard
