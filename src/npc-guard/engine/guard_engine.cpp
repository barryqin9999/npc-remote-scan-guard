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
constexpr uint64_t kDeferredFlushSeconds = 15;
constexpr uint64_t kFileTimeTicksPerSecond = 10000000;
constexpr uint64_t kUnixEpochFileTime = 116444736000000000ULL;

constexpr wchar_t kRdpChannel[] = L"Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
constexpr wchar_t kRdpQuery[] = L"*[System[(EventID=131 or EventID=140)]]";
constexpr wchar_t kSecurityChannel[] = L"Security";
constexpr wchar_t kSecurityQuery[] = L"*[System[(EventID=4740 or EventID=4625)]]";
constexpr wchar_t kLsmChannel[] = L"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
constexpr wchar_t kLsmQuery[] = L"*[System[(EventID=21 or EventID=25)]]";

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

uint64_t QpcAddSat(uint64_t start, uint64_t delta) noexcept {
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    return delta > max - start ? max : start + delta;
}

uint64_t QpcDeadline(uint64_t start, uint64_t seconds, uint64_t frequency) noexcept {
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    if (seconds > (max - start) / frequency) return max;
    return start + seconds * frequency;
}

uint64_t WindowStart(uint64_t now_qpc, uint64_t window_qpc) noexcept {
    return now_qpc > window_qpc ? now_qpc - window_qpc : 0;
}

int64_t SampleUtc(uint64_t sample_qpc, int64_t now_utc, uint64_t now_qpc,
                  uint64_t frequency) noexcept {
    return now_utc - static_cast<int64_t>((now_qpc - std::min(sample_qpc, now_qpc)) / frequency);
}

template <typename Map, typename Time, typename Latest>
auto MakeRoom(Map& entries, const typename Map::key_type& key, size_t max_size,
              Time timestamp, Latest latest) {
    auto entry = entries.find(key);
    if (entry != entries.end()) return entry;
    if (entries.size() == max_size) {
        const auto oldest = std::min_element(entries.begin(), entries.end(),
            [&](const auto& left, const auto& right) { return latest(left.second) < latest(right.second); });
        if (timestamp < latest(oldest->second)) return entries.end();
        entries.erase(oldest);
    }
    return entries.try_emplace(key).first;
}

template <typename Item, typename TimeOf>
bool InsertRecent(std::vector<Item>& samples, const Item& sample, size_t capacity, TimeOf time_of) {
    const auto timestamp = time_of(sample);
    if (capacity == 0) return false;
    while (samples.size() >= capacity) {
        if (timestamp < time_of(samples.front())) return false;
        samples.erase(samples.begin());
    }
    const auto position = std::upper_bound(samples.begin(), samples.end(), timestamp,
        [&](auto time, const Item& item) { return time < time_of(item); });
    samples.insert(position, sample);
    return true;
}

template <typename Map, typename Time, typename TimeOf>
bool PruneSamples(Map& ledger, Time oldest, TimeOf time_of) {
    bool changed = false;
    for (auto it = ledger.begin(); it != ledger.end();) {
        auto& samples = it->second;
        const auto first = std::lower_bound(samples.begin(), samples.end(), oldest,
            [&](const auto& sample, Time cutoff) { return time_of(sample) < cutoff; });
        if (first != samples.begin()) {
            samples.erase(samples.begin(), first);
            changed = true;
        }
        if (samples.empty()) it = ledger.erase(it);
        else ++it;
    }
    return changed;
}

NormalizedIp ScanSubnet(const NormalizedIp& ip) noexcept {
    auto subnet = ip;
    const auto length = ip.family == NPC_GUARD_AF_IPV4 ? 3 : 8;
    std::fill(subnet.bytes.begin() + length, subnet.bytes.end(), uint8_t{0});
    return subnet;
}

bool CollectsShortConnections(const GuardConfig& cfg) noexcept {
    return cfg.scan_guard_enabled || cfg.slow_scan_guard_enabled || cfg.dist_scan_guard_enabled;
}

const char* AttributionReason(AttributionResult result) noexcept {
    switch (result) {
        case AttributionResult::No131: return "No131";
        case AttributionResult::ZeroPort: return "ZeroPort";
        case AttributionResult::NoConnMmf: return "NoConnMmf";
        case AttributionResult::NoSlot: return "NoSlot";
        case AttributionResult::AmbiguousSlot: return "AmbiguousSlot";
        case AttributionResult::TornRead: return "TornRead";
        case AttributionResult::NonPublicIp: return "NonPublicIp";
        case AttributionResult::Matched: return "Matched";
    }
    return "Unknown";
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
    uint64_t event_ticks = 0;
    int64_t event_utc = 0;
    std::wstring endpoint;
    std::wstring client_port;
    std::wstring username;
    std::wstring domain;
    uint32_t status = 0;
    uint32_t sub_status = 0;
};

uint64_t ParseEventTime(const std::wstring& timestamp) noexcept;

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
    std::wstring status;
    std::wstring sub_status;
    const auto payload_field = [&](std::wstring_view name) {
        if (name == L"Status") return &status;
        if (name == L"SubStatus") return &sub_status;
        return PayloadField(fields, name);
    };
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
                    fields.event_ticks = ParseEventTime(std::wstring(ReadAttribute(*reader, L"SystemTime")));
                    if (fields.event_ticks >= kUnixEpochFileTime) {
                        fields.event_utc = static_cast<int64_t>(
                            (fields.event_ticks - kUnixEpochFileTime) / kFileTimeTicksPerSecond);
                    }
                    reader->MoveToElement();
                }
            } else if (depth == 2 && section == Section::EventData && name == L"Data") {
                capture = payload_field(ReadAttribute(*reader, L"Name"));
                reader->MoveToElement();
            } else if (depth >= 2 && section == Section::UserData) {
                capture = payload_field(name);
            }
            if (capture) {
                capture->clear();
                if (reader->IsEmptyElement()) capture = nullptr;
            }
        }
    }
    const auto parse_status = [](std::wstring_view value) {
        const auto number = ParseNumber(value, 16).value_or(0);
        return number <= std::numeric_limits<uint32_t>::max() ? static_cast<uint32_t>(number) : 0u;
    };
    fields.status = parse_status(status);
    fields.sub_status = parse_status(sub_status);
    return result == S_FALSE;
}

uint64_t FileTimeTicks(const FILETIME& time) noexcept {
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

uint64_t ParseEventTime(const std::wstring& timestamp) noexcept {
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

    return FileTimeTicks(file_time) + fraction;
}

uint64_t EventQpc(uint64_t event_ticks, uint64_t frequency) noexcept {
    if (event_ticks == 0) return 0;
    const uint64_t before = QueryQpcNow();
    FILETIME file_time{};
    ::GetSystemTimePreciseAsFileTime(&file_time);
    const uint64_t after = QueryQpcNow();
    const uint64_t anchor = before + (after - before) / 2;
    const uint64_t now_ticks = FileTimeTicks(file_time);
    if (event_ticks >= now_ticks) return anchor;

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
    if (CollectsShortConnections(config_) != CollectsShortConnections(cfg)) {
        scan_pulses_.clear();
        recent_short_conns_.clear();
        recent_short_conn_order_.clear();
        pending_slow_scans_.clear();
        pending_slow_conn_gens_.clear();
    }
    if (!cfg.slow_scan_guard_enabled) {
        pending_slow_scans_.clear();
        pending_slow_conn_gens_.clear();
    } else if (cfg.slow_scan_grace_ms < config_.slow_scan_grace_ms) {
        const uint64_t grace_qpc = QpcForMilliseconds(cfg.slow_scan_grace_ms, qpc_freq_);
        for (auto& item : pending_slow_scans_) {
            item.settle_qpc = std::min(item.settle_qpc, QpcAddSat(item.pulse.qpc, grace_qpc));
        }
    }
    if (!cfg.dist_scan_guard_enabled) {
        dist_subnet_buckets_.clear();
        dist_storm_ips_.clear();
        ExpireStormLocked(std::numeric_limits<uint64_t>::max());
    }
    config_ = cfg;
    const auto check_capacity = [&](const char* key, uint32_t threshold, size_t capacity) {
        if (threshold > capacity) {
            EmitLog(LogLevel::A, "config_threshold_capacity", std::string(key) + "=" +
                    std::to_string(threshold) + " exceeds evidence capacity=" + std::to_string(capacity));
        }
    };
    if (cfg.slow_auth_guard_enabled) {
        check_capacity("slow_auth_threshold_strikes", cfg.slow_auth_threshold_strikes, std::max<size_t>(16, std::min<size_t>(1000, cfg.slow_auth_threshold_strikes)));
    }
    if (cfg.slow_scan_guard_enabled) {
        check_capacity("slow_scan_threshold_count", cfg.slow_scan_threshold_count, std::max<size_t>(16, std::min<size_t>(1000, cfg.slow_scan_threshold_count)));
    }
    if (cfg.dist_scan_guard_enabled) {
        check_capacity("dist_subnet_unique_ips", cfg.dist_subnet_unique_ips, kMaxDistSubnetIpsPerBucket);
    }
    RebuildWhitelistLocked();
    PublishSnapshotLocked(QueryUtcEpochSec(), QueryQpcNow());
    if (config_loaded_) MarkUrgentDirtyLocked();
    config_loaded_ = true;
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
    scan_ban_evidence_.clear();
    for (auto ban : state.active_bans) {
        if (ban.expires_at_utc <= now_utc || !IsPublicBannableIp(ban.ip)) continue;
        const auto seconds = static_cast<uint64_t>(ban.expires_at_utc) - static_cast<uint64_t>(now_utc);
        ban.expire_qpc = QpcDeadline(now_qpc, seconds, qpc_freq_);
        bans_.insert_or_assign(ban.ip, ban);
        if (bans_.size() > NPC_GUARD_MAX_BANS) {
            const auto oldest = std::min_element(bans_.begin(), bans_.end(), [](const auto& a, const auto& b) { return a.second.expires_at_utc < b.second.expires_at_utc; });
            bans_.erase(oldest);
        }
    }
    recurrences_.clear();
    for (const auto& recurrence : state.recurrences) {
        if (recurrence.window_until_utc >= now_utc && IsPublicBannableIp(recurrence.ip)) {
            recurrences_.insert_or_assign(recurrence.ip, recurrence);
            if (recurrences_.size() > 8192) {
                const auto oldest = std::min_element(recurrences_.begin(), recurrences_.end(), [](const auto& a, const auto& b) { return a.second.window_until_utc < b.second.window_until_utc; });
                recurrences_.erase(oldest);
            }
        }
    }
    const auto restore_samples = [&](const auto& saved, auto& ledger, uint32_t hours,
                                     size_t capacity, size_t sample_capacity, auto sample_from, auto time_of) {
        ledger.clear();
        const auto last = [&](const auto& samples) { return time_of(samples.back()); };
        const auto oldest = now_utc - hours * kSecondsPerHour;
        for (const auto& [address, samples] : saved) {
            NormalizedIp ip{};
            if (!ParseNormalizedIp(address, ip) || !IsPublicBannableIp(ip)) continue;
            for (const int64_t time : samples) {
                if (time < oldest || time > now_utc + 60) continue;
                const auto entry = MakeRoom(ledger, ip, capacity, time, last);
                if (entry != ledger.end()) {
                    InsertRecent(entry->second, sample_from(time), sample_capacity, time_of);
                }
            }
        }
    };
    restore_samples(state.slow_auth_strikes, slow_auth_strikes_, config_.slow_auth_window_hours,
                    kMaxSlowAuthIps, std::max<size_t>(16, std::min<size_t>(1000, config_.slow_auth_threshold_strikes)), std::identity{}, std::identity{});
    restore_samples(state.slow_scan_pulses, slow_scan_pulses_, config_.slow_scan_window_hours,
                    kMaxSlowScanIps, std::max<size_t>(16, std::min<size_t>(1000, config_.slow_scan_threshold_count)), [](int64_t utc) { return SlowScanPulse{utc, {0, 0}}; },
                    [](const SlowScanPulse& pulse) { return pulse.utc; });
    watched_scan_subnets_.clear();
    for (const auto& [address, deadline] : state.watched_scan_subnets) {
        CidrEntry subnet{};
        if (deadline <= now_utc || !ParseCidr(address, subnet) ||
            subnet.prefix_len != (subnet.ip.family == NPC_GUARD_AF_IPV4 ? 24 : 64)) continue;
        const auto entry = MakeRoom(watched_scan_subnets_, ScanSubnet(subnet.ip),
                                    kMaxWatchedScanSubnets, deadline, std::identity{});
        if (entry != watched_scan_subnets_.end()) entry->second = std::max(entry->second, deadline);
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
    const auto export_samples = [&](const auto& ledger, auto& saved, uint32_t hours, auto time_of) {
        const int64_t oldest = now_utc - hours * kSecondsPerHour;
        for (const auto& [ip, samples] : ledger) {
            std::vector<int64_t> times;
            for (const auto& sample : samples) {
                const auto time = time_of(sample);
                if (time >= oldest) times.push_back(time);
            }
            if (!times.empty()) saved.emplace(FormatNormalizedIp(ip), std::move(times));
        }
    };
    export_samples(slow_auth_strikes_, state.slow_auth_strikes,
                   config_.slow_auth_window_hours, std::identity{});
    export_samples(slow_scan_pulses_, state.slow_scan_pulses, config_.slow_scan_window_hours,
                   [](const SlowScanPulse& pulse) { return pulse.utc; });
    for (const auto& [subnet, deadline] : watched_scan_subnets_) {
        if (deadline <= now_utc) continue;
        const uint8_t prefix = subnet.family == NPC_GUARD_AF_IPV4 ? 24 : 64;
        state.watched_scan_subnets.emplace(FormatCidr({subnet, prefix}), deadline);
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
    const auto previous_lsm = std::exchange(lsm_sub_, nullptr);
    wevt_disabled_ = true;
    lock.unlock();
    if (previous_rdp) ::EvtClose(previous_rdp);
    if (previous_sec) ::EvtClose(previous_sec);
    if (previous_lsm) ::EvtClose(previous_lsm);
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
        DWORD lsm_error = ERROR_SUCCESS;
        lsm_sub_ = Subscribe(kLsmChannel, kLsmQuery, 0, this,
            [](EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID context, EVT_HANDLE event) -> DWORD {
                return LsmEventCallback(static_cast<DWORD>(action), context, event);
            }, lsm_error);
        if (!lsm_sub_) {
            EmitLog(LogLevel::A, "wevt_subscribe",
                    "LocalSessionManager/Operational optional subscribe failed (" + std::to_string(lsm_error) + ")");
        }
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
    const auto lsm = std::exchange(lsm_sub_, nullptr);
    lock.unlock();
    if (rdp) ::EvtClose(rdp);
    if (security) ::EvtClose(security);
    if (lsm) ::EvtClose(lsm);
}

void GuardEngine::OnEvent131(const std::string& activity_id, uint16_t local_src_port,
                             uint64_t event_qpc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    if (!AdvanceCursorLocked(record_id, rdp_last_record_id_)) return;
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
}

void GuardEngine::OnEvent140(const std::string& activity_id, uint64_t event_qpc,
                             int64_t now_utc, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    if (!AdvanceCursorLocked(record_id, rdp_last_record_id_)) return;
    ++events_140_total_;
    if (degraded_read_only_ || shutting_down_) return;

    const auto found = activity_index_.find(activity_id);
    AttributedConn attributed{};
    auto result = AttributionResult::No131;
    if (found != activity_index_.end()) {
        const auto& anchor = activity_ring_[found->second];
        result = conn_reader_.LookupUnique(anchor.local_src_port, event_qpc, qpc_freq_ * 2ULL,
                                          attributed, anchor.event_qpc);
    }
    if (result != AttributionResult::Matched) {
        ++skipped_ambiguous_;
        ++hourly_skipped_ambiguous_;
        if (config_.log_level == LogLevel::C || diag_until_utc_ > now_utc) {
            EmitLog(LogLevel::C, "insufficient_evidence", "record_id=" + std::to_string(record_id) +
                    " reason=" + AttributionReason(result));
        }
        return;
    }
    TrackConnWriterLocked(attributed.writer_start_qpc);
    const auto& ip = attributed.visitor_ip;
    if (RemoveScanPulseLocked(ip, attributed.conn_generation, now_utc, QueryQpcNow())) {
        PublishSnapshotLocked(now_utc, QueryQpcNow());
        EmitLog(LogLevel::A, "scan_ban_revoked", FormatNormalizedIp(ip));
    }
    if (!seen_conn_gens_.try_emplace(attributed.conn_generation, event_qpc).second) return;
    seen_conn_gen_order_.push_back(attributed.conn_generation);
    if (seen_conn_gen_order_.size() > kConnDedupCapacity) {
        seen_conn_gens_.erase(seen_conn_gen_order_.front());
        seen_conn_gen_order_.pop_front();
    }
    if (!IsWhitelistedLocked(ip)) RecordStrikeLocked(ip, event_qpc, now_utc);
}

void GuardEngine::OnEventSessionSuccess(const std::string& activity_id, uint64_t event_qpc,
                                        int64_t now_utc, uint64_t record_id) {
    (void)record_id;
    const std::lock_guard lock(mu_);
    if (degraded_read_only_ || shutting_down_ || activity_id.empty()) return;

    const auto found = activity_index_.find(activity_id);
    if (found == activity_index_.end()) return;
    const auto& anchor = activity_ring_[found->second];
    AttributedConn attributed{};
    const auto result = conn_reader_.LookupUnique(anchor.local_src_port, event_qpc, qpc_freq_ * 10ULL,
                                                  attributed, anchor.event_qpc);
    if (result != AttributionResult::Matched) return;

    TrackConnWriterLocked(attributed.writer_start_qpc);
    const auto& ip = attributed.visitor_ip;
    const uint64_t now_qpc = QueryQpcNow();
    const uint32_t trust_ms = std::max<uint32_t>(config_.slow_scan_grace_ms, 5000u) + 5000u;
    const uint64_t trust_until = QpcAddSat(now_qpc, QpcForMilliseconds(trust_ms, qpc_freq_));
    auto& existing_trust = session_verified_until_qpc_[ip];
    if (trust_until > existing_trust) existing_trust = trust_until;

    const uint64_t lookback_qpc = QpcForMilliseconds(config_.slow_scan_grace_ms + 5000u, qpc_freq_);
    const uint64_t lead_qpc = qpc_freq_ * 2ULL;
    const uint64_t ref_qpc = event_qpc != 0 ? event_qpc : now_qpc;
    const uint64_t window_start = WindowStart(ref_qpc, lookback_qpc);
    const uint64_t window_end = QpcAddSat(ref_qpc, lead_qpc);
    size_t suppressed = 0;
    for (auto it = pending_slow_scans_.begin(); it != pending_slow_scans_.end();) {
        if (it->ip == ip && it->pulse.qpc >= window_start && it->pulse.qpc <= window_end) {
            pending_slow_conn_gens_.erase(it->pulse.conn_generation);
            it = pending_slow_scans_.erase(it);
            ++suppressed;
        } else {
            ++it;
        }
    }
    const auto burst = scan_pulses_.find(ip);
    if (burst != scan_pulses_.end()) {
        auto& pulses = burst->second;
        for (auto it = pulses.rbegin(); it != pulses.rend(); ++it) {
            if (it->qpc >= window_start && it->qpc <= window_end) {
                pulses.erase(std::next(it).base());
                break;
            }
        }
        if (pulses.empty()) scan_pulses_.erase(burst);
    }
    if (config_.log_level == LogLevel::C || diag_until_utc_ > now_utc) {
        EmitLog(LogLevel::C, "session_verified", FormatNormalizedIp(ip) +
                " suppressed_pending=" + std::to_string(suppressed));
    }
}

void GuardEngine::OnEvent139(const std::string& remote_ip, uint64_t record_id) {
    const std::lock_guard lock(mu_);
    if (!AdvanceCursorLocked(record_id, rdp_last_record_id_)) return;
    NormalizedIp ip{};
    if (!ParseNormalizedIp(remote_ip, ip) || !IsPublicBannableIp(ip)) return;
    const std::string canonical = FormatNormalizedIp(ip);
    const auto existing = unauth_scan_counts_.find(canonical);
    if (existing != unauth_scan_counts_.end()) ++existing->second;
    else if (unauth_scan_counts_.size() < kMaxUnauthIps) unauth_scan_counts_.emplace(canonical, 1);
}

void GuardEngine::OnEvent4740(const std::string& username, int64_t now_utc,
                              uint64_t now_qpc, uint64_t record_id, int64_t event_utc) {
    const std::lock_guard lock(mu_);
    if (!AdvanceCursorLocked(record_id, sec_last_record_id_)) return;
    ++events_4740_total_;
    ++hourly_4740_total_;
    ActivateLockoutGuardLocked(event_utc, now_utc, now_qpc, "Event 4740 for " + username);
}

void GuardEngine::OnEvent4625(const std::string& username, uint32_t sub_status,
                              bool is_enabled_local_user, int64_t now_utc,
                              uint64_t now_qpc, uint64_t record_id, uint32_t status, int64_t event_utc) {
    const std::lock_guard lock(mu_);
    if (!AdvanceCursorLocked(record_id, sec_last_record_id_)) return;
    if (is_enabled_local_user) {
        ++events_4625_enabled_user_;
        ++hourly_4625_enabled_user_;
    }
    if (status == kAccountLockedOut || sub_status == kAccountLockedOut) {
        ActivateLockoutGuardLocked(event_utc, now_utc, now_qpc, "Event 4625 account lockout for " + username);
    }
}

void GuardEngine::RecordStrikeLocked(const NormalizedIp& ip, uint64_t event_qpc, int64_t now_utc) {
    const uint64_t now_qpc = QueryQpcNow();
    if (IsBannedLocked(ip, now_utc, now_qpc)) return;

    if (!strikes_.contains(ip) && strikes_.size() >= 8192) {
        const auto oldest = std::min_element(strikes_.begin(), strikes_.end(), [](const auto& a, const auto& b) { return a.second.last_debounce_start_qpc < b.second.last_debounce_start_qpc; });
        strikes_.erase(oldest);
    }
    auto& strike = strikes_[ip];
    const uint64_t debounce_qpc = config_.debounce_seconds * qpc_freq_;
    const uint64_t previous = strike.last_debounce_start_qpc;
    if (strike.has_debounce && std::max(event_qpc, previous) - std::min(event_qpc, previous) < debounce_qpc) {
        return;
    }
    strike.last_debounce_start_qpc = std::max(event_qpc, previous);
    strike.has_debounce = true;

    const uint64_t window_qpc = config_.strike_window_minutes * 60ULL * qpc_freq_;
    const uint64_t oldest_qpc = WindowStart(now_qpc, window_qpc);
    std::erase_if(strike.strike_qpcs, [oldest_qpc](uint64_t qpc) { return qpc < oldest_qpc; });
    if (event_qpc >= oldest_qpc) strike.strike_qpcs.push_back(event_qpc);
    if (config_.log_level == LogLevel::C || diag_until_utc_ > now_utc) {
        EmitLog(LogLevel::C, "strike", FormatNormalizedIp(ip));
    }
    const bool fast_hit = strike.strike_qpcs.size() >= config_.threshold_strikes;
    size_t count = strike.strike_qpcs.size();
    if (!fast_hit) {
        if (!config_.slow_auth_guard_enabled) return;
        const int64_t oldest = now_utc - config_.slow_auth_window_hours * kSecondsPerHour;
        const int64_t sample = SampleUtc(event_qpc, now_utc, now_qpc, qpc_freq_);
        if (sample < oldest) return;
        std::set<NormalizedIp> long_sessions;
        conn_reader_.CollectActiveLongSessionIps(now_qpc,
            QpcForMilliseconds(config_.scan_short_conn_max_ms, qpc_freq_), long_sessions);
        if (long_sessions.contains(ip)) return;
        const auto entry = MakeRoom(slow_auth_strikes_, ip, kMaxSlowAuthIps, sample,
                                    [](const auto& samples) { return samples.back(); });
        if (entry == slow_auth_strikes_.end()) return;
        auto& samples = entry->second;
        std::erase_if(samples, [oldest](int64_t time) { return time < oldest; });
        InsertRecent(samples, sample, std::max<size_t>(16, std::min<size_t>(1000, config_.slow_auth_threshold_strikes)), std::identity{});
        MarkDeferredDirtyLocked();
        count = samples.size();
        if (count < config_.slow_auth_threshold_strikes) return;
    }

    strikes_.erase(ip);
    if (slow_auth_strikes_.erase(ip) != 0) MarkDeferredDirtyLocked();
    if (!fast_hit && config_.mode == GuardMode::Observe) {
        EmitLog(LogLevel::A, "slow_observe_hit", FormatNormalizedIp(ip) + " strikes=" + std::to_string(count));
        return;
    }
    const auto hours = fast_hit ? config_.first_ban_hours : config_.slow_auth_ban_hours;
    const auto ban = ApplyBanLocked(ip, static_cast<uint32_t>(count), hours * kSecondsPerHour, now_utc, now_qpc);
    if (!fast_hit) {
        ++slow_bans_total_;
        ++hourly_slow_bans_;
    }
    PublishSnapshotLocked(now_utc, QueryQpcNow());
    EmitLog(LogLevel::A, !fast_hit ? "slow_ban" : (ban.is_lockout_cooldown ? "lockout_guard_cooldown" : "ban"),
            FormatNormalizedIp(ip) + " level=" + std::to_string(ban.level) +
            " strikes=" + std::to_string(ban.strike_count) + " seconds=" +
            std::to_string(ban.expires_at_utc - now_utc));
}

BanRecord GuardEngine::ApplyBanLocked(const NormalizedIp& ip, uint32_t count, int64_t first_ban_seconds,
                                      int64_t now_utc, uint64_t now_qpc) {
    if (!bans_.contains(ip) && bans_.size() >= NPC_GUARD_MAX_BANS) {
        std::erase_if(bans_, [now_utc, now_qpc](const auto& entry) { return !IsBanActive(entry.second, now_utc, now_qpc); });
        std::erase_if(scan_ban_evidence_, [this](const auto& entry) { return !bans_.contains(entry.first); });
        if (bans_.size() >= NPC_GUARD_MAX_BANS) {
            const auto oldest = std::min_element(bans_.begin(), bans_.end(), [](const auto& a, const auto& b) { return a.second.expires_at_utc < b.second.expires_at_utc; });
            scan_ban_evidence_.erase(oldest->first);
            bans_.erase(oldest);
        }
    }
    if (!recurrences_.contains(ip) && recurrences_.size() >= 8192) {
        std::erase_if(recurrences_, [now_utc](const auto& entry) { return entry.second.window_until_utc < now_utc; });
        if (recurrences_.size() >= 8192) {
            const auto oldest = std::min_element(recurrences_.begin(), recurrences_.end(), [](const auto& a, const auto& b) { return a.second.window_until_utc < b.second.window_until_utc; });
            recurrences_.erase(oldest);
        }
    }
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
    MarkUrgentDirtyLocked();
    return ban;
}

bool GuardEngine::IsBannedLocked(const NormalizedIp& ip, int64_t now_utc, uint64_t now_qpc) const {
    const auto ban = bans_.find(ip);
    return ban != bans_.end() && IsBanActive(ban->second, now_utc, now_qpc);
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
    pending_slow_scans_.clear();
    pending_slow_conn_gens_.clear();
    session_verified_until_qpc_.clear();
    scan_ban_evidence_.clear();
    dist_subnet_buckets_.clear();
    dist_storm_ips_.clear();
    ExpireStormLocked(std::numeric_limits<uint64_t>::max());
    // The surviving UTC samples remain valid across an NPC writer restart.
    for (auto& [ip, samples] : slow_scan_pulses_) {
        for (auto& sample : samples) sample.pulse = {};
    }
}

bool GuardEngine::RemoveScanPulseLocked(const NormalizedIp& ip, uint64_t conn_generation,
                                        int64_t now_utc, uint64_t now_qpc) {
    const auto same_conn = [conn_generation](const ScanPulse& pulse) {
        return pulse.conn_generation == conn_generation;
    };
    const auto same_slow_conn = [&](const SlowScanPulse& pulse) { return same_conn(pulse.pulse); };
    const auto remove = [&ip](auto& ledger, auto matches) {
        const auto entry = ledger.find(ip);
        if (entry == ledger.end()) return false;
        const bool changed = std::erase_if(entry->second, matches) != 0;
        if (entry->second.empty()) ledger.erase(entry);
        return changed;
    };
    remove(scan_pulses_, same_conn);
    if (pending_slow_conn_gens_.erase(conn_generation) != 0) {
        std::erase_if(pending_slow_scans_, [conn_generation](const PendingSlowScan& item) {
            return item.pulse.conn_generation == conn_generation;
        });
    }
    if (remove(slow_scan_pulses_, same_slow_conn)) MarkDeferredDirtyLocked();
    remove(dist_storm_ips_, same_conn);
    const auto bucket = dist_subnet_buckets_.find(ScanSubnet(ip));
    if (bucket != dist_subnet_buckets_.end()) {
        remove(bucket->second, same_conn);
        const auto oldest = WindowStart(now_qpc, config_.dist_subnet_window_minutes * 60ULL * qpc_freq_);
        PruneSamples(bucket->second, oldest, [](const ScanPulse& pulse) { return pulse.qpc; });
        if (bucket->second.size() < config_.dist_subnet_unique_ips &&
            watched_scan_subnets_.erase(ScanSubnet(ip)) != 0) MarkDeferredDirtyLocked();
        if (bucket->second.empty()) dist_subnet_buckets_.erase(bucket);
    }

    const auto evidence = scan_ban_evidence_.find(ip);
    if (evidence == scan_ban_evidence_.end()) return false;
    auto& saved = evidence->second;
    const bool burst_changed = std::erase_if(saved.burst, same_conn) != 0;
    const bool slow_changed = std::erase_if(saved.slow, same_slow_conn) != 0;
    const bool subnet_changed = std::erase_if(saved.subnet, same_conn) != 0;
    const bool invalidated = saved.defense == ScanDefense::Slow ?
        slow_changed && saved.slow.size() < saved.threshold : saved.defense == ScanDefense::Subnet ?
        subnet_changed && saved.subnet.empty() : burst_changed && saved.burst.size() < saved.threshold;
    if (!invalidated) return false;

    const bool active = IsBannedLocked(ip, now_utc, now_qpc);
    bans_.erase(ip);
    if (saved.previous_recurrence && saved.previous_recurrence->window_until_utc >= now_utc) {
        recurrences_.insert_or_assign(ip, *saved.previous_recurrence);
    } else {
        recurrences_.erase(ip);
    }
    const uint64_t burst_start = WindowStart(now_qpc, config_.scan_window_seconds * qpc_freq_);
    std::erase_if(saved.burst, [burst_start](const auto& sample) { return sample.qpc < burst_start; });
    if (!saved.burst.empty()) {
        const auto entry = MakeRoom(scan_pulses_, ip, kMaxSlowScanIps, saved.burst.back().qpc,
                                    [](const auto& samples) { return samples.back().qpc; });
        if (entry != scan_pulses_.end()) entry->second = std::move(saved.burst);
    }
    const int64_t slow_start = now_utc - config_.slow_scan_window_hours * kSecondsPerHour;
    std::erase_if(saved.slow, [slow_start](const auto& sample) { return sample.utc < slow_start; });
    if (!saved.slow.empty()) {
        const auto entry = MakeRoom(slow_scan_pulses_, ip, kMaxSlowScanIps, saved.slow.back().utc,
                                    [](const auto& samples) { return samples.back().utc; });
        if (entry != slow_scan_pulses_.end()) entry->second = std::move(saved.slow);
    }
    scan_ban_evidence_.erase(evidence);
    MarkUrgentDirtyLocked();
    return active;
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
    if (engine.shutting_down_) return;
    const auto now_utc = QueryUtcEpochSec();
    const auto now_qpc = QueryQpcNow();
    engine.NotifyDeferredIfDueLocked(now_qpc);
    if (CollectsShortConnections(engine.config_) && !engine.degraded_read_only_ &&
        engine.TickScanLocked(now_utc, now_qpc)) {
        engine.PublishSnapshotLocked(now_utc, now_qpc, true);
    }
}

bool GuardEngine::TickScanLocked(int64_t now_utc, uint64_t now_qpc) {
    if (shutting_down_ || degraded_read_only_) return false;
    ExpireStormLocked(now_qpc);
    const auto previous_bans = scan_bans_total_;
    const auto settle_pending = [&]() {
        SettlePendingSlowScansLocked(now_utc, std::max(now_qpc, QueryQpcNow()));
        return previous_bans != scan_bans_total_;
    };
    if (!conn_reader_.EnsureOpen()) return settle_pending();
    if (!conn_reader_.IsShortRingAvailable()) {
        if (!warned_short_ring_unavailable_) {
            warned_short_ring_unavailable_ = true;
            EmitLog(LogLevel::A, "short_conn_ring_unavailable", "ConnSlots has no compatible short-connection ring");
        }
        return settle_pending();
    }

    const uint64_t writer_start = conn_reader_.WriterStartQpc();
    if (writer_start == 0) return settle_pending();
    TrackConnWriterLocked(writer_start);
    std::vector<ShortConnEvent> events;
    uint64_t overflows = 0;
    conn_reader_.DrainShortConnRing(last_scan_seq_, events, overflows);
    if (writer_start != conn_reader_.WriterStartQpc()) {
        last_scan_seq_ = 0;
        return settle_pending();
    }
    short_conn_ring_overflows_ += overflows;
    short_conn_total_ += events.size();
    if (!CollectsShortConnections(config_)) return settle_pending();
    if (events.empty() && pending_slow_scans_.empty()) return false;

    // The writer can finish connections between the caller's clock sample and the ring read.
    now_qpc = std::max(now_qpc, QueryQpcNow());
    if (!events.empty()) {
        const auto min_duration = QpcForMilliseconds(config_.scan_short_conn_max_ms, qpc_freq_);
        std::set<NormalizedIp> long_sessions;
        conn_reader_.CollectActiveLongSessionIps(now_qpc, min_duration, long_sessions);
        if (writer_start != conn_reader_.WriterStartQpc()) return settle_pending();

        const auto exempt = [&](const NormalizedIp& ip) {
            return IsWhitelistedLocked(ip) || long_sessions.contains(ip) ||
                   IsSessionVerifiedLocked(ip, now_qpc);
        };
        const auto pulse_qpc = [](const ScanPulse& pulse) { return pulse.qpc; };
        const auto burst_start = WindowStart(now_qpc, config_.scan_window_seconds * qpc_freq_);
        const auto slow_start = now_utc - config_.slow_scan_window_hours * kSecondsPerHour;
        const auto debounce = QpcForMilliseconds(config_.scan_debounce_ms, qpc_freq_);
        const size_t burst_capacity = std::max({1u, config_.scan_threshold_count, config_.dist_storm_ip_threshold});
        if (config_.dist_scan_guard_enabled) {
            PruneSamples(dist_storm_ips_, WindowStart(now_qpc, config_.dist_storm_window_seconds * qpc_freq_), pulse_qpc);
            std::erase_if(dist_storm_ips_, [&](const auto& entry) { return exempt(entry.first); });
        }

        for (const auto& event : events) {
            const auto& ip = event.visitor_ip;
            if (!IsPublicBannableIp(ip) || exempt(ip) || IsBannedLocked(ip, now_utc, now_qpc) ||
                event.conn_generation == 0 || seen_conn_gens_.contains(event.conn_generation) ||
                recent_short_conns_.contains(event.conn_generation) || event.start_qpc == 0 ||
                event.end_qpc < event.start_qpc || event.end_qpc > now_qpc ||
                event.duration_ms >= config_.scan_short_conn_max_ms) continue;

            const ScanPulse pulse{event.end_qpc, event.conn_generation};
            const int64_t utc = SampleUtc(pulse.qpc, now_utc, now_qpc, qpc_freq_);
            auto burst = scan_pulses_.find(ip);
            if (burst != scan_pulses_.end()) {
                auto& pulses = burst->second;
                const auto next = std::lower_bound(pulses.begin(), pulses.end(), pulse.qpc,
                    [](const ScanPulse& sample, uint64_t qpc) { return sample.qpc < qpc; });
                if ((next != pulses.end() && next->qpc - pulse.qpc < debounce) ||
                    (next != pulses.begin() && pulse.qpc - std::prev(next)->qpc < debounce)) continue;
                std::erase_if(pulses, [burst_start](const ScanPulse& sample) { return sample.qpc < burst_start; });
                if (pulses.empty()) {
                    scan_pulses_.erase(burst);
                    burst = scan_pulses_.end();
                }
            }
            if (pulse.qpc >= burst_start) {
                burst = MakeRoom(scan_pulses_, ip, kMaxSlowScanIps, pulse.qpc,
                                 [](const auto& pulses) { return pulses.back().qpc; });
                if (burst != scan_pulses_.end()) InsertRecent(burst->second, pulse, burst_capacity, pulse_qpc);
            }
            recent_short_conns_.insert(event.conn_generation);
            recent_short_conn_order_.push_back(event.conn_generation);
            if (recent_short_conn_order_.size() > kConnDedupCapacity) {
                recent_short_conns_.erase(recent_short_conn_order_.front());
                recent_short_conn_order_.pop_front();
            }

            if (config_.dist_scan_guard_enabled &&
                RecordDistributedScanLocked(ip, pulse, long_sessions, now_utc, now_qpc)) continue;

            const size_t burst_count = burst == scan_pulses_.end() ? 0 : burst->second.size();
            const bool tightened = scan_storm_until_qpc_ > now_qpc &&
                (!config_.scan_guard_enabled || config_.dist_storm_ip_threshold < config_.scan_threshold_count);
            const auto threshold = tightened ? config_.dist_storm_ip_threshold : config_.scan_threshold_count;
            if ((tightened || config_.scan_guard_enabled) && burst_count >= threshold) {
                IssueScanBanLocked(ip, tightened ? ScanDefense::Storm : ScanDefense::Burst,
                                   static_cast<uint32_t>(burst_count), threshold, now_utc, now_qpc);
            } else if (config_.slow_scan_guard_enabled && utc >= slow_start) {
                if (config_.slow_scan_grace_ms == 0) {
                    RecordSlowScanSampleLocked(ip, pulse, utc, now_utc, now_qpc);
                } else {
                    EnqueuePendingSlowScanLocked(ip, pulse, utc, now_utc, now_qpc);
                }
            }
        }
    }
    SettlePendingSlowScansLocked(now_utc, now_qpc);
    return previous_bans != scan_bans_total_;
}

bool GuardEngine::IsSessionVerifiedLocked(const NormalizedIp& ip, uint64_t now_qpc) const noexcept {
    const auto it = session_verified_until_qpc_.find(ip);
    return it != session_verified_until_qpc_.end() && it->second > now_qpc;
}

void GuardEngine::RecordSlowScanSampleLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                             int64_t utc, int64_t now_utc, uint64_t now_qpc) {
    if (!config_.slow_scan_guard_enabled || IsWhitelistedLocked(ip) ||
        IsBannedLocked(ip, now_utc, now_qpc) || seen_conn_gens_.contains(pulse.conn_generation)) {
        return;
    }
    const auto slow_start = now_utc - config_.slow_scan_window_hours * kSecondsPerHour;
    if (utc < slow_start) return;
    const auto slow_utc = [](const SlowScanPulse& sample) { return sample.utc; };
    const auto entry = MakeRoom(slow_scan_pulses_, ip, kMaxSlowScanIps, utc,
                                [](const auto& samples) { return samples.back().utc; });
    if (entry == slow_scan_pulses_.end()) return;
    auto& samples = entry->second;
    const bool pruned = std::erase_if(samples, [slow_start](const auto& sample) {
        return sample.utc < slow_start;
    }) != 0;
    const size_t cap = std::max<size_t>(16, std::min<size_t>(1000, config_.slow_scan_threshold_count));
    if (InsertRecent(samples, SlowScanPulse{utc, pulse}, cap, slow_utc) || pruned) {
        MarkDeferredDirtyLocked();
    }
    if (samples.size() >= config_.slow_scan_threshold_count) {
        IssueScanBanLocked(ip, ScanDefense::Slow, static_cast<uint32_t>(samples.size()),
                           config_.slow_scan_threshold_count, now_utc, now_qpc);
    }
}

void GuardEngine::EnqueuePendingSlowScanLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                               int64_t utc, int64_t now_utc, uint64_t now_qpc) {
    if (IsSessionVerifiedLocked(ip, now_qpc)) return;
    if (!pending_slow_conn_gens_.insert(pulse.conn_generation).second) return;
    if (pending_slow_scans_.size() >= kMaxPendingSlowScans) {
        const auto oldest = pending_slow_scans_.front();
        pending_slow_scans_.pop_front();
        pending_slow_conn_gens_.erase(oldest.pulse.conn_generation);
        ++pending_slow_overflows_;
        if (pending_slow_overflows_ == 1 || (pending_slow_overflows_ % 256) == 0) {
            EmitLog(LogLevel::A, "slow_scan_pending_overflow",
                    "count=" + std::to_string(pending_slow_overflows_) + " action=early_settle");
        }
        if (!IsSessionVerifiedLocked(oldest.ip, now_qpc)) {
            RecordSlowScanSampleLocked(oldest.ip, oldest.pulse, oldest.utc, now_utc, now_qpc);
        }
    }
    const uint64_t grace_qpc = QpcForMilliseconds(config_.slow_scan_grace_ms, qpc_freq_);
    pending_slow_scans_.push_back(PendingSlowScan{ip, pulse, utc, QpcAddSat(pulse.qpc, grace_qpc)});
}

void GuardEngine::SettlePendingSlowScansLocked(int64_t now_utc, uint64_t now_qpc) {
    std::erase_if(session_verified_until_qpc_, [now_qpc](const auto& entry) {
        return entry.second <= now_qpc;
    });
    if (pending_slow_scans_.empty()) return;
    std::vector<PendingSlowScan> due;
    for (auto it = pending_slow_scans_.begin(); it != pending_slow_scans_.end();) {
        if (now_qpc >= it->settle_qpc) {
            pending_slow_conn_gens_.erase(it->pulse.conn_generation);
            due.push_back(*it);
            it = pending_slow_scans_.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& item : due) {
        if (IsSessionVerifiedLocked(item.ip, now_qpc)) continue;
        RecordSlowScanSampleLocked(item.ip, item.pulse, item.utc, now_utc, now_qpc);
    }
}

void GuardEngine::ExpireStormLocked(uint64_t now_qpc) {
    if (scan_storm_until_qpc_ != 0 && scan_storm_until_qpc_ <= now_qpc) {
        scan_storm_until_qpc_ = 0;
        EmitLog(LogLevel::A, "scan_storm_exit", "Global scan alert expired");
    }
}

bool GuardEngine::RecordDistributedScanLocked(const NormalizedIp& ip, const ScanPulse& pulse,
                                               const std::set<NormalizedIp>& long_sessions,
                                               int64_t now_utc, uint64_t now_qpc) {
    const auto time_of = [](const ScanPulse& sample) { return sample.qpc; };
    const auto latest = [](const auto& samples) { return samples.back().qpc; };
    if (pulse.qpc >= WindowStart(now_qpc, config_.dist_storm_window_seconds * qpc_freq_)) {
        const auto storm = MakeRoom(dist_storm_ips_, ip, kMaxDistStormIps, pulse.qpc, latest);
        if (storm != dist_storm_ips_.end()) {
            InsertRecent(storm->second, pulse, kMaxSlowTimestampsPerIp, time_of);
            if (scan_storm_until_qpc_ == 0 && dist_storm_ips_.size() >= config_.dist_storm_unique_ips) {
                scan_storm_until_qpc_ = QpcDeadline(now_qpc, config_.dist_storm_hold_minutes * 60ULL, qpc_freq_);
                EmitLog(LogLevel::A, "scan_storm_enter", "unique_ips=" + std::to_string(dist_storm_ips_.size()));
            }
        }
    }

    const auto subnet = ScanSubnet(ip);
    const auto watched = watched_scan_subnets_.find(subnet);
    if (watched != watched_scan_subnets_.end() && watched->second > now_utc) {
        IssueScanBanLocked(ip, ScanDefense::Subnet, 1, 1, now_utc, now_qpc, {pulse});
        return true;
    }

    const auto oldest = WindowStart(now_qpc, config_.dist_subnet_window_minutes * 60ULL * qpc_freq_);
    if (pulse.qpc < oldest) return false;
    for (auto it = dist_subnet_buckets_.begin(); it != dist_subnet_buckets_.end();) {
        PruneSamples(it->second, oldest, time_of);
        if (it->second.empty()) it = dist_subnet_buckets_.erase(it);
        else ++it;
    }
    const auto bucket = MakeRoom(dist_subnet_buckets_, subnet, kMaxDistSubnetBuckets, pulse.qpc,
        [&](const DistIpEvidence& peers) {
            const auto newest = std::max_element(peers.begin(), peers.end(),
                [&](const auto& left, const auto& right) {
                    return latest(left.second) < latest(right.second);
                });
            return latest(newest->second);
        });
    if (bucket == dist_subnet_buckets_.end()) return false;
    auto& peers = bucket->second;
    PruneSamples(peers, oldest, time_of);
    std::erase_if(peers, [&](const auto& entry) {
        return IsWhitelistedLocked(entry.first) || long_sessions.contains(entry.first);
    });
    const auto peer = MakeRoom(peers, ip, kMaxDistSubnetIpsPerBucket, pulse.qpc, latest);
    if (peer == peers.end() || !InsertRecent(peer->second, pulse, kMaxSlowTimestampsPerIp, time_of) ||
        peers.size() < config_.dist_subnet_unique_ips) return false;

    if (config_.mode == GuardMode::Enforce) {
        const auto deadline = now_utc + config_.dist_subnet_watch_hours * kSecondsPerHour;
        const auto entry = MakeRoom(watched_scan_subnets_, subnet, kMaxWatchedScanSubnets,
                                    deadline, std::identity{});
        if (entry != watched_scan_subnets_.end()) {
            entry->second = deadline;
            MarkUrgentDirtyLocked();
        }
    }
    const auto count = static_cast<uint32_t>(peers.size());
    for (const auto& [member, evidence] : peers) {
        if (IsBannedLocked(member, now_utc, now_qpc)) continue;
        IssueScanBanLocked(member, ScanDefense::Subnet, count, 1, now_utc, now_qpc, evidence);
    }
    return true;
}

void GuardEngine::IssueScanBanLocked(const NormalizedIp& ip, ScanDefense defense, uint32_t count,
                                     size_t threshold, int64_t now_utc, uint64_t now_qpc,
                                     const std::vector<ScanPulse>& subnet_evidence) {
    uint32_t hours = config_.scan_ban_hours;
    const char* reason = "scan_ban";
    const char* observe = "scan_observe_hit";
    switch (defense) {
        case ScanDefense::Slow:
            hours = config_.slow_scan_ban_hours;
            reason = "slow_scan_ban";
            observe = "slow_scan_observe_hit";
            break;
        case ScanDefense::Subnet:
            hours = config_.dist_subnet_ban_hours;
            reason = "dist_subnet_scan_ban";
            observe = "dist_scan_observe_hit";
            break;
        case ScanDefense::Storm:
            reason = "dist_storm_scan_ban";
            observe = "dist_scan_observe_hit";
            break;
        case ScanDefense::Burst:
            break;
    }

    ScanBanEvidence evidence{};
    auto burst = scan_pulses_.extract(ip);
    auto slow = slow_scan_pulses_.extract(ip);
    for (auto it = pending_slow_scans_.begin(); it != pending_slow_scans_.end();) {
        if (it->ip == ip) {
            pending_slow_conn_gens_.erase(it->pulse.conn_generation);
            it = pending_slow_scans_.erase(it);
        } else {
            ++it;
        }
    }
    if (!slow.empty()) MarkDeferredDirtyLocked();
    const std::string detail = FormatNormalizedIp(ip) + " count=" + std::to_string(count);
    if (config_.mode == GuardMode::Observe) {
        ++scan_would_ban_total_;
        EmitLog(LogLevel::A, observe, detail + " reason=" + reason);
        return;
    }

    evidence.defense = defense;
    evidence.threshold = threshold;
    if (!burst.empty()) evidence.burst = std::move(burst.mapped());
    if (!slow.empty()) evidence.slow = std::move(slow.mapped());
    evidence.subnet = subnet_evidence;
    const auto prior = recurrences_.find(ip);
    if (prior != recurrences_.end()) evidence.previous_recurrence = prior->second;
    const auto seconds = std::min(hours * kSecondsPerHour, config_.max_ban_days * kSecondsPerDay);
    const auto ban = ApplyBanLocked(ip, count, seconds, now_utc, now_qpc);
    scan_ban_evidence_.insert_or_assign(ip, std::move(evidence));
    ++scan_bans_total_;
    if (defense == ScanDefense::Slow) {
        ++slow_scan_bans_total_;
        ++hourly_slow_scan_bans_;
    } else if (defense == ScanDefense::Subnet || defense == ScanDefense::Storm) {
        ++dist_scan_bans_total_;
        ++hourly_dist_scan_bans_;
    }
    EmitLog(LogLevel::A, reason, detail + " level=" + std::to_string(ban.level) +
            " seconds=" + std::to_string(ban.expires_at_utc - now_utc));
}

void GuardEngine::ActivateLockoutGuardLocked(int64_t event_utc, int64_t now_utc, uint64_t now_qpc,
                                             const std::string& reason) {
    const int64_t seconds = config_.lockout_guard_minutes * kSecondsPerMinute;
    if (seconds == 0 || degraded_read_only_ || shutting_down_) return;
    if (event_utc == 0) event_utc = now_utc;
    const int64_t deadline = std::min(event_utc, std::numeric_limits<int64_t>::max() - seconds) + seconds;
    if (deadline <= now_utc) return;
    if (deadline <= lockout_guard_until_utc_ &&
        IsLockoutActive(lockout_guard_until_utc_, lockout_guard_until_qpc_, now_utc, now_qpc)) return;
    lockout_guard_until_utc_ = deadline;
    lockout_guard_until_qpc_ = QpcDeadline(now_qpc, static_cast<uint64_t>(deadline) -
                                           static_cast<uint64_t>(now_utc), qpc_freq_);
    PublishSnapshotLocked(now_utc, QueryQpcNow());
    MarkUrgentDirtyLocked();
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
    const auto pulse_qpc = [](const ScanPulse& pulse) { return pulse.qpc; };
    PruneSamples(scan_pulses_, WindowStart(now_qpc, config_.scan_window_seconds * qpc_freq_), pulse_qpc);
    const auto subnet_start = WindowStart(now_qpc, config_.dist_subnet_window_minutes * 60ULL * qpc_freq_);
    for (auto it = dist_subnet_buckets_.begin(); it != dist_subnet_buckets_.end();) {
        PruneSamples(it->second, subnet_start, pulse_qpc);
        if (it->second.empty()) it = dist_subnet_buckets_.erase(it);
        else ++it;
    }
    PruneSamples(dist_storm_ips_, WindowStart(now_qpc, config_.dist_storm_window_seconds * qpc_freq_), pulse_qpc);
    const bool auth_changed = PruneSamples(slow_auth_strikes_,
        now_utc - config_.slow_auth_window_hours * kSecondsPerHour, std::identity{});
    const bool scan_changed = PruneSamples(slow_scan_pulses_,
        now_utc - config_.slow_scan_window_hours * kSecondsPerHour,
        [](const SlowScanPulse& pulse) { return pulse.utc; });
    const bool watched_changed = std::erase_if(watched_scan_subnets_, [now_utc](const auto& entry) {
        return entry.second <= now_utc;
    }) != 0;
    if (auth_changed || scan_changed) MarkDeferredDirtyLocked();
    if (bans_changed || recurrence_changed || lockout_expired || watched_changed) MarkUrgentDirtyLocked();
}

void GuardEngine::Tick(int64_t now_utc, uint64_t now_qpc) {
    {
        const std::lock_guard lock(mu_);
        PruneExpiredLocked(now_utc, now_qpc);
        TickScanLocked(now_utc, now_qpc);
        NotifyDeferredIfDueLocked(now_qpc);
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

GuardStatus GuardEngine::GetStatus(int64_t now_utc, uint64_t now_qpc) const {
    const std::lock_guard lock(mu_);
    GuardStatus status{};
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
    status.slow_bans_total = slow_bans_total_;
    status.slow_scan_bans_total = slow_scan_bans_total_;
    status.dist_scan_bans_total = dist_scan_bans_total_;
    status.scan_storm_active = scan_storm_until_qpc_ > now_qpc;
    status.watched_subnets_count = CountWatchedSubnetsLocked(now_utc);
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
    scan_pulses_.erase(ip);
    for (auto it = pending_slow_scans_.begin(); it != pending_slow_scans_.end();) {
        if (it->ip == ip) {
            pending_slow_conn_gens_.erase(it->pulse.conn_generation);
            it = pending_slow_scans_.erase(it);
        } else {
            ++it;
        }
    }
    const bool reset_slow_auth = slow_auth_strikes_.erase(ip) != 0;
    const bool reset_slow_scan = slow_scan_pulses_.erase(ip) != 0;
    if (removed) {
        PublishSnapshotLocked(now_utc, now_qpc);
        EmitLog(LogLevel::A, "unban", FormatNormalizedIp(ip));
    }
    if (removed || reset_recurrence || reset_slow_auth || reset_slow_scan) MarkUrgentDirtyLocked();
    return removed;
}

GuardMode GuardEngine::SetMode(GuardMode new_mode, int64_t now_utc, uint64_t now_qpc) {
    const std::lock_guard lock(mu_);
    const GuardMode previous = config_.mode;
    if (!degraded_read_only_ && new_mode != previous) {
        config_.mode = new_mode;
        PublishSnapshotLocked(now_utc, now_qpc);
        MarkUrgentDirtyLocked();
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
    MarkUrgentDirtyLocked();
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
        MarkUrgentDirtyLocked();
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
    MarkUrgentDirtyLocked();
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
    if (merged_wl_.size() > 512) EmitLog(LogLevel::A, "whitelist_capacity", "Merged whitelist exceeds 512 entries; snapshot will be truncated");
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
    summary.slow_bans_total = std::exchange(hourly_slow_bans_, 0);
    summary.slow_scan_bans_total = std::exchange(hourly_slow_scan_bans_, 0);
    summary.dist_scan_bans_total = std::exchange(hourly_dist_scan_bans_, 0);
    summary.scan_storm_active = scan_storm_until_qpc_ > QueryQpcNow();
    summary.watched_subnets_count = CountWatchedSubnetsLocked(QueryUtcEpochSec());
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
    now_qpc = QueryQpcNow();
    if (now_qpc <= last_snapshot_qpc_) now_qpc = last_snapshot_qpc_ + 1;
    last_snapshot_qpc_ = now_qpc;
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

bool GuardEngine::AdvanceCursorLocked(uint64_t record_id, uint64_t& cursor) {
    if (record_id == 0) return true;
    if (record_id <= cursor) return false;
    cursor = record_id;
    MarkDeferredDirtyLocked();
    return true;
}

bool GuardEngine::IsDirty() const {
    const std::lock_guard lock(mu_);
    return urgent_dirty_ || deferred_dirty_;
}

bool GuardEngine::HasUrgentDirty() const {
    const std::lock_guard lock(mu_);
    return urgent_dirty_;
}

bool GuardEngine::HasDeferredDirty() const {
    const std::lock_guard lock(mu_);
    return deferred_dirty_;
}

void GuardEngine::ClearDirtyFlags() {
    const std::lock_guard lock(mu_);
    urgent_dirty_ = false;
    deferred_dirty_ = false;
    deferred_notify_qpc_ = 0;
}

void GuardEngine::MarkUrgentDirtyLocked() {
    urgent_dirty_ = true;
    deferred_notify_qpc_ = 0;
    if (callbacks_.on_state_dirty) callbacks_.on_state_dirty();
}

void GuardEngine::MarkDeferredDirtyLocked() {
    deferred_dirty_ = true;
    if (deferred_notify_qpc_ == 0) {
        deferred_notify_qpc_ = QpcDeadline(QueryQpcNow(), kDeferredFlushSeconds, qpc_freq_);
    }
}

void GuardEngine::NotifyDeferredIfDueLocked(uint64_t now_qpc) {
    if (deferred_notify_qpc_ != 0 && now_qpc >= deferred_notify_qpc_) {
        deferred_notify_qpc_ = 0;
        if (deferred_dirty_ && callbacks_.on_state_dirty) callbacks_.on_state_dirty();
    }
}

uint32_t GuardEngine::CountWatchedSubnetsLocked(int64_t now_utc) const {
    return static_cast<uint32_t>(std::count_if(watched_scan_subnets_.begin(), watched_scan_subnets_.end(),
        [now_utc](const auto& entry) { return entry.second > now_utc; }));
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

DWORD WINAPI GuardEngine::LsmEventCallback(DWORD action, PVOID context, HANDLE event_handle) {
    auto& engine = *static_cast<GuardEngine*>(context);
    try {
        if (action == EvtSubscribeActionDeliver) {
            engine.HandleLsmEventHandle(event_handle);
        } else if (action == EvtSubscribeActionError) {
            const std::lock_guard lock(engine.mu_);
            if (!engine.wevt_disabled_) {
                engine.EmitLog(LogLevel::A, "wevt_subscribe", "LocalSessionManager subscription error (" +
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
    if (record_id == 0) return;
    const uint64_t event_id = ParseNumber(fields.event_id).value_or(0);
    const uint64_t event_qpc = EventQpc(fields.event_ticks, qpc_freq_);
    std::string activity = ToUtf8(Trim(fields.activity_id));
    for (char& ch : activity) {
        if (ch >= 'A' && ch <= 'F') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (event_id == 131) {
        if (event_qpc == 0) activity.clear();
        OnEvent131(activity, LocalSourcePort(fields), event_qpc, record_id);
    }
    else if (event_id == 140) {
        if (event_qpc == 0) activity.clear();
        OnEvent140(activity, event_qpc, QueryUtcEpochSec(), record_id);
    }
}

void GuardEngine::HandleSecEventHandle(HANDLE event_handle) {
    EventFields fields{};
    if (!ReadEventFields(event_handle, fields)) return;
    const uint64_t record_id = ParseNumber(fields.record_id).value_or(0);
    if (record_id == 0 || fields.event_utc <= 0) return;
    const uint64_t event_id = ParseNumber(fields.event_id).value_or(0);
    const std::wstring username(Trim(fields.username));
    const int64_t now_utc = QueryUtcEpochSec();
    const uint64_t now_qpc = QueryQpcNow();
    if (event_id == 4740) {
        OnEvent4740(ToUtf8(username), now_utc, now_qpc, record_id, fields.event_utc);
    } else if (event_id == 4625) {
        const bool enabled = IsEnabledLocalUser(username, std::wstring(Trim(fields.domain)));
        OnEvent4625(ToUtf8(username), fields.sub_status, enabled, now_utc, now_qpc, record_id,
                    fields.status, fields.event_utc);
    }
}

void GuardEngine::HandleLsmEventHandle(HANDLE event_handle) {
    EventFields fields{};
    if (!ReadEventFields(event_handle, fields)) return;
    const uint64_t record_id = ParseNumber(fields.record_id).value_or(0);
    if (record_id == 0) return;
    const uint64_t event_id = ParseNumber(fields.event_id).value_or(0);
    if (event_id != 21 && event_id != 25) return;
    const uint64_t event_qpc = EventQpc(fields.event_ticks, qpc_freq_);
    std::string activity = ToUtf8(Trim(fields.activity_id));
    for (char& ch : activity) {
        if (ch >= 'A' && ch <= 'F') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (event_qpc == 0 || activity.empty()) return;
    OnEventSessionSuccess(activity, event_qpc, QueryUtcEpochSec(), record_id);
}

} // namespace npcguard
