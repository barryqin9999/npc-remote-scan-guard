#include "guard_engine.hpp"

#include <lm.h>
#include <shlwapi.h>
#include <winevt.h>
#include <xmllite.h>

#include <algorithm>
#include <cwchar>
#include <iterator>
#include <limits>
#include <memory>
#include <utility>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "xmllite.lib")

namespace npcguard {
namespace detail {

extern std::mutex ban_snapshot_mutex;

} // namespace detail
namespace {

constexpr int64_t kSecondsPerMinute = 60;
constexpr int64_t kSecondsPerHour = 3600;
constexpr int64_t kSecondsPerDay = 86400;
constexpr uint32_t kAccountLockedOut = 0xC0000234u;
constexpr size_t kMaxUnauthIps = 1024;
constexpr size_t kTopUnauthIps = 10;

constexpr wchar_t kRdpChannel[] = L"Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
constexpr wchar_t kRdpQuery[] = L"*[System[(EventID=131 or EventID=140)]]";
constexpr wchar_t kSecurityChannel[] = L"Security";
constexpr wchar_t kSecurityQuery[] = L"*[System[(EventID=4740 or EventID=4625)]]";

// Serialize subscribe/close with Tick's retry. Callbacks only take the engine mutex:
// EvtClose may wait for a callback, so it must run outside that mutex.
std::recursive_mutex subscription_mutex;

bool IsBanActive(const BanRecord& ban, int64_t now_utc, uint64_t now_qpc) noexcept {
    return now_utc < ban.expires_at_utc && now_qpc < ban.expire_qpc;
}

bool IsLockoutActive(int64_t until_utc, uint64_t until_qpc,
                     int64_t now_utc, uint64_t now_qpc) noexcept {
    return until_utc > now_utc && until_qpc > now_qpc;
}

uint64_t QpcForMilliseconds(uint32_t milliseconds, uint64_t frequency) noexcept {
    return (frequency / 1000) * milliseconds + (frequency % 1000) * milliseconds / 1000;
}

uint64_t QpcDeadline(uint64_t start, uint64_t seconds, uint64_t frequency) noexcept {
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    if (seconds > (max - start) / frequency) return max;
    return start + seconds * frequency;
}

void ScheduleRetry(uint32_t& count, uint64_t& deadline, uint64_t now, uint64_t freq) noexcept {
    const uint64_t seconds = count < 3 ? 10 : 3600;
    if (count < 3) ++count;
    deadline = QpcDeadline(now, seconds, freq);
}

EVT_HANDLE Subscribe(const wchar_t* channel, const wchar_t* query, uint64_t record_id,
                     void* context, EVT_SUBSCRIBE_CALLBACK callback, DWORD& error) {
    EVT_HANDLE bookmark = nullptr;
    DWORD flags = EvtSubscribeToFutureEvents;
    if (record_id != 0) {
        const std::wstring xml = std::wstring(L"<BookmarkList><Bookmark Channel='") + channel +
                                 L"' RecordId='" + std::to_wstring(record_id) +
                                 L"' IsCurrent='true'/></BookmarkList>";
        bookmark = ::EvtCreateBookmark(xml.c_str());
        if (!bookmark) {
            error = ::GetLastError();
            return nullptr;
        }
        flags = EvtSubscribeStartAfterBookmark;
    }
    EVT_HANDLE sub = ::EvtSubscribe(nullptr, nullptr, channel, query, bookmark, context, callback, flags);
    error = sub ? ERROR_SUCCESS : ::GetLastError();
    if (bookmark) ::EvtClose(bookmark);
    return sub;
}

struct EventFields {
    std::wstring event_id;
    std::wstring record_id;
    std::wstring activity_id;
    std::wstring system_time;
    std::wstring endpoint;
    std::wstring client_port;
    std::wstring username;
    std::wstring domain;
    std::wstring sub_status;
};

struct ComRelease {
    template <typename T>
    void operator()(T* object) const noexcept { object->Release(); }
};

std::wstring_view Trim(std::wstring_view value) noexcept {
    constexpr std::wstring_view whitespace = L" \t\r\n";
    const size_t first = value.find_first_not_of(whitespace);
    if (first == std::wstring_view::npos) return {};
    return value.substr(first, value.find_last_not_of(whitespace) - first + 1);
}

std::optional<uint64_t> ParseNumber(std::wstring_view text, unsigned base = 10) noexcept {
    text = Trim(text);
    if (base == 16 && (text.substr(0, 2) == L"0x" || text.substr(0, 2) == L"0X")) {
        text.remove_prefix(2);
    }
    if (text.empty()) return std::nullopt;
    uint64_t value = 0;
    for (wchar_t ch : text) {
        unsigned digit = base;
        if (ch >= L'0' && ch <= L'9') digit = static_cast<unsigned>(ch - L'0');
        else if (ch >= L'a' && ch <= L'f') digit = static_cast<unsigned>(ch - L'a') + 10;
        else if (ch >= L'A' && ch <= L'F') digit = static_cast<unsigned>(ch - L'A') + 10;
        if (digit >= base || value > (std::numeric_limits<uint64_t>::max() - digit) / base) {
            return std::nullopt;
        }
        value = value * base + digit;
    }
    return value;
}

std::string ToUtf8(std::wstring_view value) {
    if (value.empty()) return {};
    const int chars = static_cast<int>(value.size());
    const int size = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), chars,
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<size_t>(size), '\0');
    if (!::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), chars,
                               out.data(), size, nullptr, nullptr)) return {};
    return out;
}

std::wstring_view ReadAttribute(IXmlReader& reader, const wchar_t* name) {
    if (reader.MoveToAttributeByName(name, nullptr) != S_OK) return {};
    const wchar_t* value = nullptr;
    UINT size = 0;
    if (reader.GetValue(&value, &size) != S_OK) return {};
    return {value, size};
}

std::wstring* PayloadField(EventFields& fields, std::wstring_view name) noexcept {
    if (name == L"ClientIP" || name == L"ClientIp" || name == L"IPString") return &fields.endpoint;
    if (name == L"ClientPort" || name == L"ClientIPPort" || name == L"Port") return &fields.client_port;
    if (name == L"TargetUserName") return &fields.username;
    if (name == L"TargetDomainName") return &fields.domain;
    if (name == L"SubStatus") return &fields.sub_status;
    return nullptr;
}

bool ReadEventFields(EVT_HANDLE event, EventFields& fields) {
    DWORD size = 0;
    DWORD property_count = 0;
    if (::EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &size, &property_count) ||
        ::GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    std::vector<wchar_t> xml((size + sizeof(wchar_t) - 1) / sizeof(wchar_t));
    if (!::EvtRender(nullptr, event, EvtRenderEventXml, size, xml.data(), &size, &property_count) ||
        size <= sizeof(wchar_t)) return false;

    // Supply a UTF-16LE BOM because EvtRender returns UTF-16 without a declaration.
    xml.insert(xml.begin(), L'\uFEFF');
    std::unique_ptr<IStream, ComRelease> stream(::SHCreateMemStream(
        reinterpret_cast<const BYTE*>(xml.data()), size));
    if (!stream) return false;
    IXmlReader* raw_reader = nullptr;
    if (FAILED(::CreateXmlReader(__uuidof(IXmlReader), reinterpret_cast<void**>(&raw_reader), nullptr))) {
        return false;
    }
    std::unique_ptr<IXmlReader, ComRelease> reader(raw_reader);
    if (FAILED(reader->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
        FAILED(reader->SetInput(stream.get()))) return false;

    enum class Section { Other, System, EventData, UserData };
    Section section = Section::Other;
    std::wstring* capture = nullptr;
    XmlNodeType node{};
    HRESULT result = S_OK;
    while ((result = reader->Read(&node)) == S_OK) {
        if (node == XmlNodeType_EndElement) {
            capture = nullptr;
        } else if (node == XmlNodeType_Text || node == XmlNodeType_CDATA) {
            const wchar_t* value = nullptr;
            UINT length = 0;
            if (capture && reader->GetValue(&value, &length) == S_OK) capture->append(value, length);
        } else if (node == XmlNodeType_Element) {
            capture = nullptr;
            const wchar_t* local_name = nullptr;
            UINT length = 0;
            UINT depth = 0;
            if (reader->GetLocalName(&local_name, &length) != S_OK ||
                reader->GetDepth(&depth) != S_OK) return false;
            const std::wstring_view name(local_name, length);
            if (depth == 1) {
                if (name == L"System") section = Section::System;
                else if (name == L"EventData") section = Section::EventData;
                else if (name == L"UserData") section = Section::UserData;
                else section = Section::Other;
            } else if (depth == 2 && section == Section::System) {
                if (name == L"EventID") capture = &fields.event_id;
                else if (name == L"EventRecordID") capture = &fields.record_id;
                else if (name == L"Correlation") {
                    fields.activity_id = ReadAttribute(*reader, L"ActivityID");
                    reader->MoveToElement();
                } else if (name == L"TimeCreated") {
                    fields.system_time = ReadAttribute(*reader, L"SystemTime");
                    reader->MoveToElement();
                }
            } else if (depth == 2 && section == Section::EventData && name == L"Data") {
                capture = PayloadField(fields, ReadAttribute(*reader, L"Name"));
                reader->MoveToElement();
            } else if (depth >= 2 && section == Section::UserData) {
                capture = PayloadField(fields, name);
            }
            if (capture) {
                capture->clear();
                if (reader->IsEmptyElement()) capture = nullptr;
            }
        }
    }
    return result == S_FALSE;
}

uint64_t FileTimeTicks(const FILETIME& time) noexcept {
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

uint64_t EventQpc(const std::wstring& timestamp, uint64_t frequency) noexcept {
    if (timestamp.size() < 20 || timestamp.back() != L'Z') return 0;
    SYSTEMTIME system_time{};
    if (::swscanf_s(timestamp.c_str(), L"%4hu-%2hu-%2huT%2hu:%2hu:%2hu", &system_time.wYear,
                    &system_time.wMonth, &system_time.wDay, &system_time.wHour,
                    &system_time.wMinute, &system_time.wSecond) != 6) return 0;
    FILETIME file_time{};
    if (!::SystemTimeToFileTime(&system_time, &file_time)) return 0;

    uint64_t fraction = 0;
    if (timestamp.size() > 20) {
        const size_t digits = timestamp.size() - 21;
        if (timestamp[19] != L'.' || digits == 0 || digits > 7) return 0;
        const auto parsed = ParseNumber(std::wstring_view(timestamp).substr(20, digits));
        if (!parsed) return 0;
        fraction = *parsed;
        for (size_t i = digits; i < 7; ++i) fraction *= 10;
    }

    const uint64_t event_ticks = FileTimeTicks(file_time) + fraction;
    const uint64_t before = QueryQpcNow();
    ::GetSystemTimePreciseAsFileTime(&file_time);
    const uint64_t after = QueryQpcNow();
    const uint64_t anchor = before + (after - before) / 2;
    const uint64_t now_ticks = FileTimeTicks(file_time);
    if (event_ticks >= now_ticks) return anchor;

    constexpr uint64_t kFileTimeTicksPerSecond = 10000000;
    const uint64_t age = now_ticks - event_ticks;
    const uint64_t seconds = age / kFileTimeTicksPerSecond;
    if (seconds > anchor / frequency) return 0;
    const uint64_t subsecond = (age % kFileTimeTicksPerSecond) * frequency / kFileTimeTicksPerSecond;
    const uint64_t after_seconds = anchor - seconds * frequency;
    return subsecond < after_seconds ? after_seconds - subsecond : 0;
}

uint16_t LocalSourcePort(const EventFields& fields) {
    auto endpoint = Trim(fields.endpoint);
    auto port = ParseNumber(fields.client_port);
    NormalizedIp ip{};
    if (!ParseNormalizedIp(ToUtf8(endpoint), ip)) {
        const size_t separator = endpoint.rfind(L':');
        if (separator == std::wstring_view::npos) return 0;
        const auto embedded_port = ParseNumber(endpoint.substr(separator + 1));
        if (!embedded_port || (port && port != embedded_port) ||
            !ParseNormalizedIp(ToUtf8(endpoint.substr(0, separator)), ip)) return 0;
        port = embedded_port;
    }
    const bool loopback = ip.family == NPC_GUARD_AF_IPV4 ? ip.bytes[0] == 127 :
        (ip.bytes.back() == 1 && std::all_of(ip.bytes.begin(), ip.bytes.end() - 1,
                                            [](uint8_t byte) { return byte == 0; }));
    if (!loopback || !port || *port == 0 || *port > std::numeric_limits<uint16_t>::max()) return 0;
    return static_cast<uint16_t>(*port);
}

bool IsEnabledLocalUser(const std::wstring& username, const std::wstring& domain) noexcept {
    if (username.empty() || username == L"-" || ::_wcsicmp(username.c_str(), L"SYSTEM") == 0 ||
        ::_wcsicmp(username.c_str(), L"ANONYMOUS LOGON") == 0) return false;
    if (!domain.empty() && domain != L"." && domain != L"-") {
        wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
        if (!::GetComputerNameW(computer, &size) || ::_wcsicmp(domain.c_str(), computer) != 0) return false;
    }

    BYTE* buffer = nullptr;
    const NET_API_STATUS status = ::NetUserGetInfo(nullptr, username.c_str(), 1, &buffer);
    const bool enabled = status == NERR_Success && buffer &&
                         (reinterpret_cast<const USER_INFO_1*>(buffer)->usri1_flags & UF_ACCOUNTDISABLE) == 0;
    if (buffer) ::NetApiBufferFree(buffer);
    return enabled;
}

void SortUnique(std::vector<CidrEntry>& entries) {
    std::sort(entries.begin(), entries.end());
    entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
}

} // namespace

GuardEngine::GuardEngine(BanSnapshotWriter& ban_writer, ConnSlotsReader& conn_reader)
    : ban_writer_(ban_writer), conn_reader_(conn_reader), start_qpc_(QueryQpcNow()),
      qpc_freq_(QueryQpcFreq()), activity_ring_(kActivityRingCapacity) {
    activity_index_.reserve(kActivityRingCapacity);
    seen_conn_gens_.reserve(kConnDedupCapacity);
}

GuardEngine::~GuardEngine() {
    StopEventSubscriptions();
    ban_writer_.PublishRevoked(QueryQpcNow());
}

void GuardEngine::SetCallbacks(EngineEventCallback cb) {
    const std::lock_guard lock(mu_);
    callbacks_ = std::move(cb);
}

void GuardEngine::ApplyConfig(const GuardConfig& cfg) {
    const std::lock_guard lock(mu_);
    if (config_.ddns_whitelist_domains != cfg.ddns_whitelist_domains) ddns_wl_parsed_.clear();
    if (config_.scan_guard_enabled != cfg.scan_guard_enabled) {
        scan_pulses_.clear();
        recent_short_conns_.clear();
        recent_short_conn_order_.clear();
    }
    config_ = cfg;
    RebuildWhitelistLocked();
    PublishSnapshotLocked(QueryUtcEpochSec(), QueryQpcNow());
}

GuardConfig GuardEngine::GetConfig() const {
    const std::lock_guard lock(mu_);
    return config_;
}

void GuardEngine::SetConfigSaveCandidate(const GuardConfig* cfg) {
    const std::lock_guard lock(mu_);
    has_save_candidate_ = cfg != nullptr;
    if (cfg) save_candidate_ = *cfg;
}

GuardConfig GuardEngine::GetConfigForSave() const {
    const std::lock_guard lock(mu_);
    return has_save_candidate_ ? save_candidate_ : config_;
}

void GuardEngine::ShutdownAndRevoke() {
    const std::lock_guard lock(mu_);
    shutting_down_ = true;
    ban_writer_.PublishRevoked(QueryQpcNow());
}

void GuardEngine::PublishSnapshotNow() {
    const std::lock_guard lock(mu_);
    PublishSnapshotLocked(QueryUtcEpochSec(), QueryQpcNow());
}

bool GuardEngine::RestoreState(const PersistedState& state, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    if (state.saved_at_utc > now_utc &&
        static_cast<uint64_t>(state.saved_at_utc) - static_cast<uint64_t>(now_utc) > 300) {
        degraded_read_only_ = true;
        ban_writer_.PublishRevoked(now_qpc);
        EmitLog(LogLevel::A, "clock_rollback", "Persisted state is more than five minutes ahead of UTC");
        return false;
    }

    rdp_last_record_id_ = state.rdp_last_record_id;
    sec_last_record_id_ = state.sec_last_record_id;
    lockout_guard_until_utc_ = 0;
    lockout_guard_until_qpc_ = 0;
    if (state.lockout_guard_until_utc > now_utc) {
        lockout_guard_until_utc_ = state.lockout_guard_until_utc;
        const auto seconds = static_cast<uint64_t>(lockout_guard_until_utc_) - static_cast<uint64_t>(now_utc);
        lockout_guard_until_qpc_ = QpcDeadline(now_qpc, seconds, qpc_freq_);
    }

    bans_.clear();
    for (auto ban : state.active_bans) {
        if (ban.expires_at_utc <= now_utc || !IsPublicBannableIp(ban.ip)) continue;
        const auto seconds = static_cast<uint64_t>(ban.expires_at_utc) - static_cast<uint64_t>(now_utc);
        ban.expire_qpc = QpcDeadline(now_qpc, seconds, qpc_freq_);
        bans_.insert_or_assign(ban.ip, ban);
    }
    recurrences_.clear();
    for (const auto& recurrence : state.recurrences) {
        if (recurrence.window_until_utc >= now_utc && IsPublicBannableIp(recurrence.ip)) {
            recurrences_.insert_or_assign(recurrence.ip, recurrence);
        }
    }
    PublishSnapshotLocked(now_utc, now_qpc);
    return true;
}

PersistedState GuardEngine::ExportState(int64_t now_utc) const {
    const std::lock_guard lock(mu_);
    PersistedState state;
    state.saved_at_utc = now_utc;
    state.rdp_last_record_id = rdp_last_record_id_;
    state.sec_last_record_id = sec_last_record_id_;
    if (lockout_guard_until_utc_ > now_utc) state.lockout_guard_until_utc = lockout_guard_until_utc_;
    for (const auto& [ip, ban] : bans_) {
        if (ban.expires_at_utc > now_utc) state.active_bans.push_back(ban);
    }
    for (const auto& [ip, recurrence] : recurrences_) {
        if (recurrence.window_until_utc >= now_utc) state.recurrences.push_back(recurrence);
    }
    return state;
}

bool GuardEngine::StartEventSubscriptions(bool disable_wevt, std::string& err_out) {
    const std::lock_guard lifecycle(subscription_mutex);
    err_out.clear();
    if (disable_wevt) {
        StopEventSubscriptions();
        StartScanTimer();
        return true;
    }

    StartScanTimer();
    std::unique_lock lock(mu_);
    if (rdp_sub_ && sec_sub_ && wevt_next_retry_qpc_ == 0) return true;
    const auto previous_rdp = std::exchange(rdp_sub_, nullptr);
    const auto previous_sec = std::exchange(sec_sub_, nullptr);
    wevt_disabled_ = true;
    lock.unlock();
    if (previous_rdp) ::EvtClose(previous_rdp);
    if (previous_sec) ::EvtClose(previous_sec);
    lock.lock();
    wevt_disabled_ = false;

    DWORD error = ERROR_SUCCESS;
    sec_sub_ = Subscribe(kSecurityChannel, kSecurityQuery, sec_last_record_id_, this,
        [](EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID context, EVT_HANDLE event) -> DWORD {
            return SecEventCallback(static_cast<DWORD>(action), context, event);
        }, error);
    if (sec_sub_) {
        rdp_sub_ = Subscribe(kRdpChannel, kRdpQuery, rdp_last_record_id_, this,
            [](EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID context, EVT_HANDLE event) -> DWORD {
                return RdpEventCallback(static_cast<DWORD>(action), context, event);
            }, error);
    }

    if (rdp_sub_ && sec_sub_) {
        wevt_retry_count_ = 0;
        wevt_next_retry_qpc_ = 0;
        return true;
    }
    const char* channel = sec_sub_ ? "RdpCoreTS/Operational" : "Security";
    err_out = std::string("EvtSubscribe failed for ") + channel + " (" + std::to_string(error) + ")";
    ScheduleRetry(wevt_retry_count_, wevt_next_retry_qpc_, QueryQpcNow(), qpc_freq_);
    EmitLog(LogLevel::A, "wevt_subscribe", err_out);
    return false;
}

void GuardEngine::StopEventSubscriptions() noexcept {
    const std::lock_guard lifecycle(subscription_mutex);
    if (scan_timer_) {
        ::SetThreadpoolTimer(scan_timer_, nullptr, 0, 0);
        ::WaitForThreadpoolTimerCallbacks(scan_timer_, TRUE);
        ::CloseThreadpoolTimer(std::exchange(scan_timer_, nullptr));
    }
    std::unique_lock lock(mu_);
    wevt_disabled_ = true;
    wevt_retry_count_ = 0;
    wevt_next_retry_qpc_ = 0;
    const auto rdp = std::exchange(rdp_sub_, nullptr);
    const auto security = std::exchange(sec_sub_, nullptr);
    lock.unlock();
    if (rdp) ::EvtClose(rdp);
    if (security) ::EvtClose(security);
}

void GuardEngine::OnEvent131(const std::string& activity_id, uint16_t local_src_port,
                             uint64_t event_qpc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    ++events_131_total_;
    if (!activity_id.empty()) {
        auto& entry = activity_ring_[activity_ring_head_];
        if (!entry.activity_id.empty()) {
            const auto previous = activity_index_.find(entry.activity_id);
            if (previous != activity_index_.end() && previous->second == activity_ring_head_) {
                activity_index_.erase(previous);
            }
        }
        entry = {activity_id, local_src_port, event_qpc};
        activity_index_.insert_or_assign(activity_id, activity_ring_head_);
        activity_ring_head_ = (activity_ring_head_ + 1) % kActivityRingCapacity;
    }
    if (record_id > rdp_last_record_id_) {
        rdp_last_record_id_ = record_id;
        NotifyDirty();
    }
}

void GuardEngine::OnEvent140(const std::string& activity_id, uint64_t event_qpc,
                             int64_t now_utc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    ++events_140_total_;
    if (record_id > rdp_last_record_id_) {
        rdp_last_record_id_ = record_id;
        NotifyDirty();
    }
    if (degraded_read_only_) return;

    const auto found = activity_index_.find(activity_id);
    AttributedConn attributed{};
    if (found == activity_index_.end() || activity_ring_[found->second].local_src_port == 0 ||
        conn_reader_.LookupUnique(activity_ring_[found->second].local_src_port, event_qpc,
                                  qpc_freq_ * 2ULL, attributed) != AttributionResult::Matched ||
        !IsPublicBannableIp(attributed.visitor_ip)) {
        ++skipped_ambiguous_;
        ++hourly_skipped_ambiguous_;
        if (config_.log_level == LogLevel::C || diag_until_utc_ > now_utc) {
            EmitLog(LogLevel::C, "insufficient_evidence", "RDP event " + std::to_string(record_id));
        }
        return;
    }
    TrackConnWriterLocked(conn_reader_.WriterStartQpc());
    RemoveScanPulseLocked(attributed.visitor_ip, attributed.conn_generation);
    const auto evidence = scan_ban_evidence_.find(attributed.visitor_ip);
    if (evidence != scan_ban_evidence_.end()) {
        auto& saved = evidence->second;
        const auto removed = std::erase_if(saved.pulses, [&](const ScanPulse& pulse) {
            return pulse.conn_generation == attributed.conn_generation;
        });
        const auto ban = bans_.find(attributed.visitor_ip);
        if (removed && saved.pulses.size() < config_.scan_threshold_count && ban != bans_.end() &&
            ban->second.banned_at_utc == saved.banned_at_utc && ban->second.expire_qpc == saved.expire_qpc) {
            bans_.erase(ban);
            if (saved.had_recurrence) recurrences_.insert_or_assign(attributed.visitor_ip, saved.previous_recurrence);
            else recurrences_.erase(attributed.visitor_ip);
            if (!saved.pulses.empty()) scan_pulses_.insert_or_assign(attributed.visitor_ip, saved.pulses);
            scan_ban_evidence_.erase(evidence);
            PublishSnapshotLocked(now_utc, QueryQpcNow());
            NotifyDirty();
        }
    }
    if (IsWhitelistedLocked(attributed.visitor_ip)) return;
    RecordStrikeLocked(attributed.visitor_ip, attributed.conn_generation, event_qpc, now_utc);
}

void GuardEngine::OnEvent139(const std::string& remote_ip, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    if (record_id > rdp_last_record_id_) {
        rdp_last_record_id_ = record_id;
        NotifyDirty();
    }
    NormalizedIp ip{};
    if (!ParseNormalizedIp(remote_ip, ip) || !IsPublicBannableIp(ip)) return;
    const std::string canonical = FormatNormalizedIp(ip);
    const auto existing = unauth_scan_counts_.find(canonical);
    if (existing != unauth_scan_counts_.end()) ++existing->second;
    else if (unauth_scan_counts_.size() < kMaxUnauthIps) unauth_scan_counts_.emplace(canonical, 1);
}

void GuardEngine::OnEvent4740(const std::string& username, int64_t now_utc,
                              uint64_t now_qpc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    ++events_4740_total_;
    ++hourly_4740_total_;
    if (record_id > sec_last_record_id_) {
        sec_last_record_id_ = record_id;
        NotifyDirty();
    }
    ActivateLockoutGuardLocked(now_utc, now_qpc, "Event 4740 for " + username);
}

void GuardEngine::OnEvent4625(const std::string& username, uint32_t sub_status,
                              bool is_enabled_local_user, int64_t now_utc,
                              uint64_t now_qpc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    if (record_id > sec_last_record_id_) {
        sec_last_record_id_ = record_id;
        NotifyDirty();
    }
    if (is_enabled_local_user) {
        ++events_4625_enabled_user_;
        ++hourly_4625_enabled_user_;
    }
    if (sub_status == kAccountLockedOut) {
        ActivateLockoutGuardLocked(now_utc, now_qpc, "Event 4625 account lockout for " + username);
    }
}

void GuardEngine::RecordStrikeLocked(const NormalizedIp& ip, uint64_t conn_gen,
                                     uint64_t event_qpc, int64_t now_utc) {
    if (!seen_conn_gens_.try_emplace(conn_gen, event_qpc).second) return;
    seen_conn_gen_order_.push_back(conn_gen);
    if (seen_conn_gen_order_.size() > kConnDedupCapacity) {
        seen_conn_gens_.erase(seen_conn_gen_order_.front());
        seen_conn_gen_order_.pop_front();
    }

    const auto active = bans_.find(ip);
    if (active != bans_.end() && IsBanActive(active->second, now_utc, event_qpc)) return;

    auto& strike = strikes_[ip];
    const uint64_t debounce_qpc = config_.debounce_seconds * qpc_freq_;
    if (strike.has_debounce && event_qpc >= strike.last_debounce_start_qpc &&
        event_qpc - strike.last_debounce_start_qpc < debounce_qpc) return;
    strike.last_debounce_start_qpc = event_qpc;
    strike.has_debounce = true;
    strike.strike_qpcs.push_back(event_qpc);

    const uint64_t window_qpc = config_.strike_window_minutes * 60ULL * qpc_freq_;
    std::erase_if(strike.strike_qpcs, [event_qpc, window_qpc](uint64_t qpc) {
        return qpc < event_qpc && event_qpc - qpc > window_qpc;
    });
    if (config_.log_level == LogLevel::C || diag_until_utc_ > now_utc) {
        EmitLog(LogLevel::C, "strike", FormatNormalizedIp(ip));
    }
    if (strike.strike_qpcs.size() < config_.threshold_strikes) return;

    const auto ban = ApplyBanLocked(ip, static_cast<uint32_t>(strike.strike_qpcs.size()),
                                    config_.first_ban_hours * kSecondsPerHour, now_utc, event_qpc);
    strikes_.erase(ip);
    PublishSnapshotLocked(now_utc, event_qpc);
    NotifyDirty();
    EmitLog(LogLevel::A, ban.is_lockout_cooldown ? "lockout_guard_cooldown" : "ban",
            FormatNormalizedIp(ip) + " level=" + std::to_string(ban.level) +
            " strikes=" + std::to_string(ban.strike_count) + " seconds=" +
            std::to_string(ban.expires_at_utc - now_utc));
}

BanRecord GuardEngine::ApplyBanLocked(const NormalizedIp& ip, uint32_t count, int64_t first_ban_seconds,
                                      int64_t now_utc, uint64_t now_qpc) {
    scan_ban_evidence_.erase(ip);
    BanRecord ban{};
    ban.ip = ip;
    ban.strike_count = count;
    ban.banned_at_utc = now_utc;
    int64_t duration = first_ban_seconds;
    if (IsLockoutActive(lockout_guard_until_utc_, lockout_guard_until_qpc_, now_utc, now_qpc)) {
        duration = std::min<int64_t>(lockout_guard_until_utc_ - now_utc, 1800);
        ban.level = 0;
        ban.is_lockout_cooldown = true;
    } else if (const auto recent = recurrences_.find(ip);
               recent != recurrences_.end() && now_utc <= recent->second.window_until_utc) {
        ban.level = recent->second.level;
        if (ban.level < std::numeric_limits<uint32_t>::max()) ++ban.level;
        if (ban.level == 2) duration = config_.second_ban_days * kSecondsPerDay;
        else if (ban.level > 2) duration = config_.max_ban_days * kSecondsPerDay;
    }
    ban.expires_at_utc = now_utc + duration;
    ban.expire_qpc = QpcDeadline(now_qpc, static_cast<uint64_t>(duration), qpc_freq_);
    if (ban.is_lockout_cooldown) {
        ban.expire_qpc = std::min(ban.expire_qpc, lockout_guard_until_qpc_);
        ++hourly_lockout_cooldowns_;
    } else {
        recurrences_.insert_or_assign(ip, RecurrenceRecord{ip, ban.level,
            ban.expires_at_utc + config_.recurrence_window_hours * kSecondsPerHour});
        ++hourly_bans_issued_;
    }
    bans_.insert_or_assign(ip, ban);
    return ban;
}

void GuardEngine::TrackConnWriterLocked(uint64_t writer_start_qpc) {
    if (writer_start_qpc == 0 || conn_writer_start_qpc_ == writer_start_qpc) return;
    conn_writer_start_qpc_ = writer_start_qpc;
    last_scan_seq_ = 0;
    seen_conn_gens_.clear();
    seen_conn_gen_order_.clear();
    recent_short_conns_.clear();
    recent_short_conn_order_.clear();
    scan_pulses_.clear();
    scan_ban_evidence_.clear();
}

void GuardEngine::RemoveScanPulseLocked(const NormalizedIp& ip, uint64_t conn_generation) {
    const auto state = scan_pulses_.find(ip);
    if (state == scan_pulses_.end()) return;
    std::erase_if(state->second, [&](const ScanPulse& pulse) {
        return pulse.conn_generation == conn_generation;
    });
    // The remaining deque is the debounce history, even when its newest pulse was removed.
    if (state->second.empty()) scan_pulses_.erase(state);
}

void GuardEngine::StartScanTimer() {
    if (scan_timer_) return;
    scan_timer_ = ::CreateThreadpoolTimer(ScanTimerCallback, this, nullptr);
    if (!scan_timer_) {
        const auto error = ::GetLastError();
        const std::lock_guard lock(mu_);
        EmitLog(LogLevel::A, "scan_poll_timer", "500 ms scan timer unavailable (" + std::to_string(error) + ")");
        return;
    }
    constexpr DWORD interval_ms = 500;
    LARGE_INTEGER due{};
    due.QuadPart = -static_cast<int64_t>(interval_ms) * 10000;
    FILETIME deadline{due.LowPart, static_cast<DWORD>(due.HighPart)};
    ::SetThreadpoolTimer(scan_timer_, &deadline, interval_ms, 0);
}

void CALLBACK GuardEngine::ScanTimerCallback(PTP_CALLBACK_INSTANCE, PVOID context, PTP_TIMER) {
    auto& engine = *static_cast<GuardEngine*>(context);
    const std::lock_guard lock(engine.mu_);
    if (!engine.config_.scan_guard_enabled || engine.degraded_read_only_) return;
    const auto now_utc = QueryUtcEpochSec();
    const auto now_qpc = QueryQpcNow();
    if (engine.TickScanLocked(now_utc, now_qpc)) {
        engine.PublishSnapshotLocked(now_utc, now_qpc, true);
    }
}

bool GuardEngine::TickScanLocked(int64_t now_utc, uint64_t now_qpc) {
    const uint64_t window_qpc = config_.scan_window_seconds * qpc_freq_;
    const uint64_t oldest_qpc = now_qpc > window_qpc ? now_qpc - window_qpc : 0;
    for (auto it = scan_pulses_.begin(); it != scan_pulses_.end();) {
        auto& pulses = it->second;
        while (!pulses.empty() && pulses.front().qpc < oldest_qpc) pulses.pop_front();
        if (pulses.empty()) it = scan_pulses_.erase(it);
        else ++it;
    }

    if (!conn_reader_.EnsureOpen()) return false;
    if (!conn_reader_.IsShortRingAvailable()) {
        if (!warned_short_ring_unavailable_) {
            warned_short_ring_unavailable_ = true;
            EmitLog(LogLevel::A, "short_conn_ring_unavailable", "ConnSlots has no compatible short-connection ring");
        }
        return false;
    }

    const uint64_t writer_start = conn_reader_.WriterStartQpc();
    if (writer_start == 0) return false;
    TrackConnWriterLocked(writer_start);
    std::vector<ShortConnEvent> events;
    uint64_t overflows = 0;
    conn_reader_.DrainShortConnRing(last_scan_seq_, events, overflows);
    if (writer_start != conn_reader_.WriterStartQpc()) {
        last_scan_seq_ = 0;
        return false;
    }
    short_conn_ring_overflows_ += overflows;
    short_conn_total_ += events.size();
    if (events.empty() || !config_.scan_guard_enabled || degraded_read_only_) return false;

    const auto min_duration = QpcForMilliseconds(config_.scan_short_conn_max_ms, qpc_freq_);
    std::set<NormalizedIp> long_sessions;
    conn_reader_.CollectActiveLongSessionIps(now_qpc, min_duration, long_sessions);
    if (writer_start != conn_reader_.WriterStartQpc()) return false;

    const auto debounce = QpcForMilliseconds(config_.scan_debounce_ms, qpc_freq_);
    bool banned = false;
    for (const auto& event : events) {
        const auto& ip = event.visitor_ip;
        if (!IsPublicBannableIp(ip) || IsWhitelistedLocked(ip) || long_sessions.contains(ip) ||
            event.conn_generation == 0 || seen_conn_gens_.contains(event.conn_generation) ||
            recent_short_conns_.contains(event.conn_generation) ||
            event.start_qpc == 0 || event.end_qpc < event.start_qpc ||
            event.end_qpc < oldest_qpc || event.duration_ms >= config_.scan_short_conn_max_ms) continue;
        const auto active_ban = bans_.find(ip);
        if (active_ban != bans_.end() && IsBanActive(active_ban->second, now_utc, now_qpc)) continue;

        auto& pulses = scan_pulses_[ip];
        const auto next = std::lower_bound(pulses.begin(), pulses.end(), event.end_qpc,
            [](const ScanPulse& pulse, uint64_t qpc) { return pulse.qpc < qpc; });
        if ((next != pulses.end() && next->qpc - event.end_qpc < debounce) ||
            (next != pulses.begin() && event.end_qpc - std::prev(next)->qpc < debounce)) continue;
        pulses.insert(next, ScanPulse{event.end_qpc, event.conn_generation});
        recent_short_conns_.emplace(event.conn_generation, RecentShortConn{ip, event.end_qpc});
        recent_short_conn_order_.push_back(event.conn_generation);
        if (recent_short_conn_order_.size() > kConnDedupCapacity) {
            const uint64_t oldest = recent_short_conn_order_.front();
            recent_short_conns_.erase(oldest);
            recent_short_conn_order_.pop_front();
        }

        if (pulses.size() < config_.scan_threshold_count) continue;
        const auto count = static_cast<uint32_t>(pulses.size());
        auto contributing_pulses = pulses;
        scan_pulses_.erase(ip);
        if (config_.mode == GuardMode::Observe) {
            ++scan_would_ban_total_;
            EmitLog(LogLevel::A, "scan_observe_hit", FormatNormalizedIp(ip) + " pulses=" + std::to_string(count));
            continue;
        }
        const auto first_ban_seconds = std::min(config_.scan_ban_hours * kSecondsPerHour,
                                                config_.max_ban_days * kSecondsPerDay);
        ScanBanEvidence evidence{};
        evidence.pulses = std::move(contributing_pulses);
        if (const auto prior = recurrences_.find(ip); prior != recurrences_.end()) {
            evidence.had_recurrence = true;
            evidence.previous_recurrence = prior->second;
        }
        const auto ban = ApplyBanLocked(ip, count, first_ban_seconds, now_utc, now_qpc);
        evidence.banned_at_utc = ban.banned_at_utc;
        evidence.expire_qpc = ban.expire_qpc;
        scan_ban_evidence_.insert_or_assign(ip, std::move(evidence));
        ++scan_bans_total_;
        banned = true;
        EmitLog(LogLevel::A, "scan_ban", FormatNormalizedIp(ip) + " level=" + std::to_string(ban.level) +
                " pulses=" + std::to_string(count) + " seconds=" + std::to_string(ban.expires_at_utc - now_utc));
    }
    if (banned) NotifyDirty();
    return banned;
}

void GuardEngine::ActivateLockoutGuardLocked(int64_t now_utc, uint64_t now_qpc, const std::string& reason) {
    const int64_t seconds = config_.lockout_guard_minutes * kSecondsPerMinute;
    const int64_t deadline = now_utc + seconds;
    const uint64_t deadline_qpc = QpcDeadline(now_qpc, static_cast<uint64_t>(seconds), qpc_freq_);
    if (seconds == 0 || (deadline <= lockout_guard_until_utc_ && deadline_qpc <= lockout_guard_until_qpc_)) {
        return;
    }
    lockout_guard_until_utc_ = std::max(deadline, lockout_guard_until_utc_);
    lockout_guard_until_qpc_ = std::max(deadline_qpc, lockout_guard_until_qpc_);
    PublishSnapshotLocked(now_utc, now_qpc);
    NotifyDirty();
    EmitLog(LogLevel::A, "lockout_guard", reason);
}

void GuardEngine::PruneExpiredLocked(int64_t now_utc, uint64_t now_qpc) {
    const bool bans_changed = std::erase_if(bans_, [now_utc, now_qpc](const auto& entry) {
        return !IsBanActive(entry.second, now_utc, now_qpc);
    }) != 0;
    std::erase_if(scan_ban_evidence_, [this](const auto& entry) { return !bans_.contains(entry.first); });
    const bool recurrence_changed = std::erase_if(recurrences_, [now_utc](const auto& entry) {
        return entry.second.window_until_utc < now_utc;
    }) != 0;
    const bool lockout_expired = lockout_guard_until_utc_ != 0 &&
        !IsLockoutActive(lockout_guard_until_utc_, lockout_guard_until_qpc_, now_utc, now_qpc);
    if (lockout_expired) {
        lockout_guard_until_utc_ = 0;
        lockout_guard_until_qpc_ = 0;
    }
    if (diag_until_utc_ <= now_utc) diag_until_utc_ = 0;

    const uint64_t window_qpc = config_.strike_window_minutes * 60ULL * qpc_freq_;
    const uint64_t debounce_qpc = config_.debounce_seconds * qpc_freq_;
    for (auto it = strikes_.begin(); it != strikes_.end();) {
        auto& state = it->second;
        std::erase_if(state.strike_qpcs, [now_qpc, window_qpc](uint64_t qpc) {
            return qpc < now_qpc && now_qpc - qpc > window_qpc;
        });
        if (state.has_debounce && now_qpc >= state.last_debounce_start_qpc &&
            now_qpc - state.last_debounce_start_qpc >= debounce_qpc) state.has_debounce = false;
        if (state.strike_qpcs.empty() && !state.has_debounce) it = strikes_.erase(it);
        else ++it;
    }
    if (bans_changed || recurrence_changed || lockout_expired) NotifyDirty();
}

void GuardEngine::Tick(int64_t now_utc, uint64_t now_qpc) {
    {
        const std::lock_guard lock(mu_);
        PruneExpiredLocked(now_utc, now_qpc);
        TickScanLocked(now_utc, now_qpc);
        PublishSnapshotLocked(now_utc, now_qpc);
        if (wevt_disabled_ || wevt_next_retry_qpc_ == 0 || now_qpc < wevt_next_retry_qpc_) return;
    }
    const std::lock_guard lifecycle(subscription_mutex);
    {
        const std::lock_guard lock(mu_);
        if (wevt_disabled_ || wevt_next_retry_qpc_ == 0 || now_qpc < wevt_next_retry_qpc_) return;
    }
    std::string error;
    StartEventSubscriptions(false, error);
}

StatusSnapshot GuardEngine::GetStatus(int64_t now_utc, uint64_t now_qpc) const {
    const std::lock_guard lock(mu_);
    StatusSnapshot status{};
    status.mode = config_.mode;
    if (now_qpc >= start_qpc_) status.uptime_sec = (now_qpc - start_qpc_) / qpc_freq_;
    status.lockout_guard_active = IsLockoutActive(lockout_guard_until_utc_, lockout_guard_until_qpc_,
                                                  now_utc, now_qpc);
    if (status.lockout_guard_active) status.lockout_guard_until_utc = lockout_guard_until_utc_;
    status.active_bans = static_cast<uint32_t>(std::count_if(bans_.begin(), bans_.end(),
        [now_utc, now_qpc](const auto& entry) { return IsBanActive(entry.second, now_utc, now_qpc); }));
    status.whitelist_count = static_cast<uint32_t>(merged_wl_.size());
    {
        const std::lock_guard snapshot_lock(detail::ban_snapshot_mutex);
        status.mmf_ban_seq = ban_writer_.LastSeqLock();
    }
    const auto stats = conn_reader_.ReadStats();
    status.npc_pid = stats.writer_pid;
    status.npc_blocked_total = stats.blocked_total;
    status.npc_allowed_total = stats.allowed_total;
    status.npc_active_conns = stats.active_protected_conns;
    status.npc_peak_conns = stats.peak_protected_conns;
    status.active_delay_slots = stats.active_delay_slots;
    status.delay_slot_overflows = stats.delay_slot_overflows;
    status.short_conn_total = short_conn_total_;
    status.short_conn_ring_overflows = short_conn_ring_overflows_;
    status.scan_bans_total = scan_bans_total_;
    status.scan_would_ban_total = scan_would_ban_total_;
    status.events_131_total = events_131_total_;
    status.events_140_total = events_140_total_;
    status.events_4740_total = events_4740_total_;
    status.events_4625_enabled_user = events_4625_enabled_user_;
    status.skipped_ambiguous = skipped_ambiguous_;
    status.diag_until_utc = diag_until_utc_ > now_utc ? diag_until_utc_ : 0;
    status.log_level = status.diag_until_utc ? LogLevel::C : config_.log_level;
    status.private_commit_bytes = QueryOwnPrivateCommitBytes();
    status.degraded_read_only = degraded_read_only_;
    return status;
}

std::vector<BanRecord> GuardEngine::ListActiveBans(int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    std::vector<BanRecord> out;
    for (const auto& [ip, ban] : bans_) {
        if (IsBanActive(ban, now_utc, now_qpc)) out.push_back(ban);
    }
    return out;
}

bool GuardEngine::UnbanIp(const NormalizedIp& ip, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    const bool removed = bans_.erase(ip) != 0;
    scan_ban_evidence_.erase(ip);
    const bool reset_recurrence = recurrences_.erase(ip) != 0;
    strikes_.erase(ip);
    if (removed) {
        PublishSnapshotLocked(now_utc, now_qpc);
        EmitLog(LogLevel::A, "unban", FormatNormalizedIp(ip));
    }
    if (removed || reset_recurrence) NotifyDirty();
    return removed;
}

GuardMode GuardEngine::SetMode(GuardMode new_mode, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    const GuardMode previous = config_.mode;
    if (!degraded_read_only_ && new_mode != previous) {
        config_.mode = new_mode;
        PublishSnapshotLocked(now_utc, now_qpc);
        EmitLog(LogLevel::A, "mode", ModeToString(new_mode));
    }
    return previous;
}

bool GuardEngine::AddStaticWhitelist(const std::string& entry, int64_t now_utc,
                                     uint64_t now_qpc, std::string& err_out) {
    const std::lock_guard lock(mu_);
    err_out.clear();
    CidrEntry cidr{};
    if (degraded_read_only_) {
        err_out = "Engine is in degraded read-only mode";
        return false;
    }
    if (!ParseCidr(entry, cidr)) {
        err_out = "Invalid IP address or CIDR";
        return false;
    }
    if (std::binary_search(static_wl_parsed_.begin(), static_wl_parsed_.end(), cidr)) return true;
    if (static_wl_parsed_.size() >= NPC_GUARD_MAX_WHITELIST) {
        err_out = "Static whitelist capacity reached";
        return false;
    }
    config_.static_whitelist.push_back(FormatCidr(cidr));
    RebuildWhitelistLocked();
    PublishSnapshotLocked(now_utc, now_qpc);
    EmitLog(LogLevel::A, "whitelist_add", FormatCidr(cidr));
    return true;
}

bool GuardEngine::RemoveStaticWhitelist(const std::string& entry, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    CidrEntry cidr{};
    if (degraded_read_only_ || !ParseCidr(entry, cidr)) return false;
    const bool removed = std::erase_if(config_.static_whitelist, [&cidr](const std::string& value) {
        CidrEntry parsed{};
        return ParseCidr(value, parsed) && parsed == cidr;
    }) != 0;
    if (removed) {
        RebuildWhitelistLocked();
        PublishSnapshotLocked(now_utc, now_qpc);
        EmitLog(LogLevel::A, "whitelist_remove", FormatCidr(cidr));
    }
    return removed;
}

void GuardEngine::UpdateDdnsWhitelist(const std::vector<CidrEntry>& resolved, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    std::vector<CidrEntry> entries;
    for (const auto& cidr : resolved) {
        const unsigned max_prefix = cidr.ip.family == NPC_GUARD_AF_IPV4 ? 32u : 128u;
        if (cidr.ip.valid() && cidr.prefix_len <= max_prefix) entries.push_back(cidr);
    }
    SortUnique(entries);
    if (entries == ddns_wl_parsed_) return;
    ddns_wl_parsed_ = std::move(entries);
    RebuildWhitelistLocked();
    PublishSnapshotLocked(now_utc, now_qpc);
}

void GuardEngine::GetWhitelistSnapshot(std::vector<std::string>& static_out,
                                       std::vector<std::string>& ddns_out) const {
    const std::lock_guard lock(mu_);
    static_out.clear();
    ddns_out.clear();
    for (const auto& entry : static_wl_parsed_) static_out.push_back(FormatCidr(entry));
    for (const auto& entry : ddns_wl_parsed_) ddns_out.push_back(FormatCidr(entry));
}

bool GuardEngine::IsWhitelistedLocked(const NormalizedIp& ip) const noexcept {
    return std::any_of(merged_wl_.begin(), merged_wl_.end(), [&ip](const CidrEntry& cidr) {
        return CidrMatches(cidr, ip);
    });
}

void GuardEngine::RebuildWhitelistLocked() {
    static_wl_parsed_.clear();
    for (const auto& entry : config_.static_whitelist) {
        CidrEntry parsed{};
        if (ParseCidr(entry, parsed)) static_wl_parsed_.push_back(parsed);
    }
    SortUnique(static_wl_parsed_);
    merged_wl_ = static_wl_parsed_;
    merged_wl_.insert(merged_wl_.end(), ddns_wl_parsed_.begin(), ddns_wl_parsed_.end());
    SortUnique(merged_wl_);
}

bool GuardEngine::StartDiag(uint32_t minutes, int64_t now_utc, LogLevel& active_level_out, int64_t& until_utc_out) {
    const std::lock_guard lock(mu_);
    if (minutes < 1 || minutes > 120) {
        until_utc_out = diag_until_utc_ > now_utc ? diag_until_utc_ : 0;
        active_level_out = until_utc_out ? LogLevel::C : config_.log_level;
        return false;
    }
    diag_until_utc_ = now_utc + minutes * kSecondsPerMinute;
    active_level_out = LogLevel::C;
    until_utc_out = diag_until_utc_;
    return true;
}

LogLevel GuardEngine::StopDiag() {
    const std::lock_guard lock(mu_);
    diag_until_utc_ = 0;
    return config_.log_level;
}

HourlySummary GuardEngine::DrainHourlySummary() {
    const std::lock_guard lock(mu_);
    HourlySummary summary{};
    summary.bans_issued = std::exchange(hourly_bans_issued_, 0);
    summary.lockout_cooldowns = std::exchange(hourly_lockout_cooldowns_, 0);
    summary.skipped_ambiguous = std::exchange(hourly_skipped_ambiguous_, 0);
    summary.events_4625_enabled_user = std::exchange(hourly_4625_enabled_user_, 0);
    summary.events_4740_total = std::exchange(hourly_4740_total_, 0);
    summary.top_unauth_ips.assign(unauth_scan_counts_.begin(), unauth_scan_counts_.end());
    unauth_scan_counts_.clear();
    std::sort(summary.top_unauth_ips.begin(), summary.top_unauth_ips.end(),
        [](const auto& lhs, const auto& rhs) {
            if (lhs.second != rhs.second) return lhs.second > rhs.second;
            return lhs.first < rhs.first;
        });
    if (summary.top_unauth_ips.size() > kTopUnauthIps) summary.top_unauth_ips.resize(kTopUnauthIps);
    return summary;
}

bool GuardEngine::IsDegradedReadOnly() const noexcept {
    const std::lock_guard lock(mu_);
    return degraded_read_only_;
}

void GuardEngine::SetDegradedReadOnly(bool degraded) noexcept {
    const std::lock_guard lock(mu_);
    degraded_read_only_ = degraded;
    if (degraded) ban_writer_.PublishRevoked(QueryQpcNow());
}

bool GuardEngine::PublishSnapshotLocked(int64_t now_utc, uint64_t now_qpc, bool skip_if_revoked) {
    if (shutting_down_ || !ban_writer_.IsInitialized()) return false;
    if (degraded_read_only_) {
        ban_writer_.PublishRevoked(now_qpc);
        return true;
    }
    std::vector<BanRecord> active_bans;
    active_bans.reserve(std::min<size_t>(bans_.size(), NPC_GUARD_MAX_BANS));
    for (const auto& [ip, ban] : bans_) {
        if (IsBanActive(ban, now_utc, now_qpc) && !IsWhitelistedLocked(ip)) {
            active_bans.push_back(ban);
            if (active_bans.size() == NPC_GUARD_MAX_BANS) break;
        }
    }
    return ban_writer_.Publish(config_, IsLockoutActive(lockout_guard_until_utc_,
        lockout_guard_until_qpc_, now_utc, now_qpc), now_qpc, merged_wl_, active_bans, skip_if_revoked);
}

void GuardEngine::EmitLog(LogLevel level, const std::string& category, const std::string& msg) const {
    if (callbacks_.on_log) callbacks_.on_log(level, category, msg);
}

void GuardEngine::NotifyDirty() const {
    if (callbacks_.on_state_dirty) callbacks_.on_state_dirty();
}

DWORD WINAPI GuardEngine::RdpEventCallback(DWORD action, PVOID context, HANDLE event_handle) {
    auto& engine = *static_cast<GuardEngine*>(context);
    try {
        if (action == EvtSubscribeActionDeliver) {
            engine.HandleRdpEventHandle(event_handle);
        } else if (action == EvtSubscribeActionError) {
            const std::lock_guard lock(engine.mu_);
            if (!engine.wevt_disabled_ && engine.wevt_next_retry_qpc_ == 0) {
                ScheduleRetry(engine.wevt_retry_count_, engine.wevt_next_retry_qpc_, QueryQpcNow(), engine.qpc_freq_);
                engine.EmitLog(LogLevel::A, "wevt_subscribe", "RdpCoreTS subscription error (" +
                    std::to_string(reinterpret_cast<ULONG_PTR>(event_handle)) + ")");
            }
        }
    } catch (...) {
        return ERROR_GEN_FAILURE;
    }
    return ERROR_SUCCESS;
}

DWORD WINAPI GuardEngine::SecEventCallback(DWORD action, PVOID context, HANDLE event_handle) {
    auto& engine = *static_cast<GuardEngine*>(context);
    try {
        if (action == EvtSubscribeActionDeliver) {
            engine.HandleSecEventHandle(event_handle);
        } else if (action == EvtSubscribeActionError) {
            const std::lock_guard lock(engine.mu_);
            if (!engine.wevt_disabled_ && engine.wevt_next_retry_qpc_ == 0) {
                ScheduleRetry(engine.wevt_retry_count_, engine.wevt_next_retry_qpc_, QueryQpcNow(), engine.qpc_freq_);
                engine.EmitLog(LogLevel::A, "wevt_subscribe", "Security subscription error (" +
                    std::to_string(reinterpret_cast<ULONG_PTR>(event_handle)) + ")");
            }
        }
    } catch (...) {
        return ERROR_GEN_FAILURE;
    }
    return ERROR_SUCCESS;
}

void GuardEngine::HandleRdpEventHandle(HANDLE event_handle) {
    EventFields fields{};
    if (!ReadEventFields(event_handle, fields)) return;
    const uint64_t record_id = ParseNumber(fields.record_id).value_or(0);
    const uint64_t event_id = ParseNumber(fields.event_id).value_or(0);
    const uint64_t event_qpc = EventQpc(fields.system_time, qpc_freq_);
    std::string activity = ToUtf8(Trim(fields.activity_id));
    for (char& ch : activity) {
        if (ch >= 'A' && ch <= 'F') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (event_id == 131) OnEvent131(activity, LocalSourcePort(fields), event_qpc, record_id);
    else if (event_id == 140) {
        if (event_qpc == 0) activity.clear();
        OnEvent140(activity, event_qpc, QueryUtcEpochSec(), record_id);
    }
}

void GuardEngine::HandleSecEventHandle(HANDLE event_handle) {
    EventFields fields{};
    if (!ReadEventFields(event_handle, fields)) return;
    const uint64_t record_id = ParseNumber(fields.record_id).value_or(0);
    const uint64_t event_id = ParseNumber(fields.event_id).value_or(0);
    const std::wstring username(Trim(fields.username));
    const int64_t now_utc = QueryUtcEpochSec();
    const uint64_t now_qpc = QueryQpcNow();
    if (event_id == 4740) {
        OnEvent4740(ToUtf8(username), now_utc, now_qpc, record_id);
    } else if (event_id == 4625) {
        const uint64_t parsed = ParseNumber(fields.sub_status, 16).value_or(0);
        const uint32_t sub_status = parsed <= std::numeric_limits<uint32_t>::max() ?
            static_cast<uint32_t>(parsed) : 0;
        const bool enabled = IsEnabledLocalUser(username, std::wstring(Trim(fields.domain)));
        OnEvent4625(ToUtf8(username), sub_status, enabled, now_utc, now_qpc, record_id);
    }
}

} // namespace npcguard
