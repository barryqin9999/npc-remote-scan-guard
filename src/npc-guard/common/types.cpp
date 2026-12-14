#include "types.hpp"

#include <psapi.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")

namespace npcguard {

uint64_t QueryQpcNow() noexcept {
    LARGE_INTEGER li{};
    ::QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

uint64_t QueryQpcFreq() noexcept {
    static const uint64_t freq = []() -> uint64_t {
        LARGE_INTEGER li{};
        ::QueryPerformanceFrequency(&li);
        return li.QuadPart > 0 ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
    }();
    return freq;
}

int64_t QueryUtcEpochSec() noexcept {
    FILETIME ft{};
    ::GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    // Windows FILETIME epoch is 1601-01-01; Unix epoch offset is 11644473600 seconds.
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100ns) {
        return 0;
    }
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff100ns) / 10000000ULL);
}

std::string FormatUtcIso8601(int64_t epoch_sec) {
    if (epoch_sec <= 0) {
        return "";
    }
    std::time_t t = static_cast<std::time_t>(epoch_sec);
    std::tm tm_utc{};
    if (gmtime_s(&tm_utc, &t) != 0) {
        return "";
    }
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

std::string JsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char hex[8]{};
                    std::snprintf(hex, sizeof(hex), "\\u%04x", static_cast<unsigned>(c));
                    out += hex;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::wstring GetEnvW(const wchar_t* name) {
    DWORD len = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (len == 0) {
        return L"";
    }
    std::wstring buf(len, L'\0');
    DWORD got = ::GetEnvironmentVariableW(name, buf.data(), len);
    if (got == 0 || got >= len) {
        return L"";
    }
    buf.resize(got);
    return buf;
}

bool IsEnvTruthy(const wchar_t* name) {
    std::wstring v = GetEnvW(name);
    return v == L"1" || v == L"true" || v == L"TRUE" || v == L"yes" || v == L"YES";
}

bool ParseNormalizedIp(std::string_view text, NormalizedIp& out) {
    out = NormalizedIp{};
    // Trim whitespace and optional brackets around IPv6
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    if (text.size() >= 2 && text.front() == '[' && text.back() == ']') {
        text.remove_prefix(1);
        text.remove_suffix(1);
    }
    // Strip IPv6 zone ID if present
    size_t pct = text.find('%');
    if (pct != std::string_view::npos) {
        text = text.substr(0, pct);
    }
    if (text.empty() || text.size() > 64) {
        return false;
    }

    std::string s(text);
    in_addr v4{};
    if (::InetPtonA(AF_INET, s.c_str(), &v4) == 1) {
        out.family = NPC_GUARD_AF_IPV4;
        std::memcpy(out.bytes.data(), &v4, 4);
        return true;
    }

    in6_addr v6{};
    if (::InetPtonA(AF_INET6, s.c_str(), &v6) == 1) {
        const uint8_t* b = reinterpret_cast<const uint8_t*>(&v6);
        // Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) -> IPv4
        bool is_v4_mapped = true;
        for (int i = 0; i < 10; ++i) {
            if (b[i] != 0) {
                is_v4_mapped = false;
                break;
            }
        }
        if (is_v4_mapped && b[10] == 0xFF && b[11] == 0xFF) {
            out.family = NPC_GUARD_AF_IPV4;
            std::memcpy(out.bytes.data(), b + 12, 4);
            return true;
        }
        out.family = NPC_GUARD_AF_IPV6;
        std::memcpy(out.bytes.data(), b, 16);
        return true;
    }
    return false;
}

std::string FormatNormalizedIp(const NormalizedIp& ip) {
    char buf[INET6_ADDRSTRLEN]{};
    if (ip.family == NPC_GUARD_AF_IPV4) {
        in_addr v4{};
        std::memcpy(&v4, ip.bytes.data(), 4);
        if (::InetNtopA(AF_INET, &v4, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    } else if (ip.family == NPC_GUARD_AF_IPV6) {
        in6_addr v6{};
        std::memcpy(&v6, ip.bytes.data(), 16);
        if (::InetNtopA(AF_INET6, &v6, buf, sizeof(buf)) != nullptr) {
            return std::string(buf);
        }
    }
    return "";
}

static void MaskIpInPlace(NormalizedIp& ip, uint8_t prefix_len) noexcept {
    const size_t total_bytes = (ip.family == NPC_GUARD_AF_IPV4) ? 4u : 16u;
    const size_t full_bytes = prefix_len / 8u;
    const uint8_t rem_bits = static_cast<uint8_t>(prefix_len % 8u);
    for (size_t i = 0; i < total_bytes; ++i) {
        if (i < full_bytes) {
            continue;
        } else if (i == full_bytes && rem_bits > 0) {
            uint8_t mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
            ip.bytes[i] = static_cast<uint8_t>(ip.bytes[i] & mask);
        } else {
            ip.bytes[i] = 0;
        }
    }
    if (ip.family == NPC_GUARD_AF_IPV4) {
        for (size_t i = 4; i < 16; ++i) ip.bytes[i] = 0;
    }
}

bool ParseCidr(std::string_view text, CidrEntry& out) {
    out = CidrEntry{};
    size_t slash = text.find('/');
    if (slash == std::string_view::npos) {
        if (!ParseNormalizedIp(text, out.ip)) {
            return false;
        }
        out.prefix_len = (out.ip.family == NPC_GUARD_AF_IPV4) ? 32u : 128u;
        return true;
    }

    std::string_view ip_part = text.substr(0, slash);
    std::string_view prefix_part = text.substr(slash + 1);
    if (prefix_part.empty() || prefix_part.size() > 3) {
        return false;
    }
    uint32_t prefix = 0;
    for (char c : prefix_part) {
        if (c < '0' || c > '9') return false;
        prefix = prefix * 10u + static_cast<uint32_t>(c - '0');
    }

    if (!ParseNormalizedIp(ip_part, out.ip)) {
        return false;
    }
    if (out.ip.family == NPC_GUARD_AF_IPV4 && ip_part.find(':') != std::string_view::npos) {
        if (prefix < 96 || prefix > 128) return false;
        prefix -= 96;
    }
    const uint32_t max_bits = (out.ip.family == NPC_GUARD_AF_IPV4) ? 32u : 128u;
    if (prefix > max_bits) {
        return false;
    }
    out.prefix_len = static_cast<uint8_t>(prefix);
    MaskIpInPlace(out.ip, out.prefix_len);
    return true;
}

std::string FormatCidr(const CidrEntry& cidr) {
    std::string s = FormatNormalizedIp(cidr.ip);
    const uint8_t full = (cidr.ip.family == NPC_GUARD_AF_IPV4) ? 32u : 128u;
    if (cidr.prefix_len < full) {
        s += "/";
        s += std::to_string(cidr.prefix_len);
    }
    return s;
}

bool IsPublicBannableIp(const NormalizedIp& ip) noexcept {
    if (ip.family == NPC_GUARD_AF_IPV4) {
        uint8_t a = ip.bytes[0];
        uint8_t b = ip.bytes[1];
        if (a == 0) return false;                              // 0.0.0.0/8 unspecified
        if (a == 127) return false;                            // 127.0.0.0/8 loopback
        if (a == 10) return false;                             // 10.0.0.0/8 RFC1918
        if (a == 172 && b >= 16 && b <= 31) return false;      // 172.16.0.0/12 RFC1918
        if (a == 192 && b == 168) return false;                // 192.168.0.0/16 RFC1918
        if (a == 169 && b == 254) return false;                // 169.254.0.0/16 link-local
        if (a == 100 && b >= 64 && b <= 127) return false;     // 100.64.0.0/10 CGNAT
        if (a >= 224) return false;                            // multicast / reserved
        return true;
    }
    if (ip.family == NPC_GUARD_AF_IPV6) {
        const auto& b = ip.bytes;
        bool all_zero = true;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) { all_zero = false; break; }
        }
        if (all_zero && (b[15] == 0 || b[15] == 1)) return false; // :: or ::1
        if ((b[0] & 0xFE) == 0xFC) return false;                  // fc00::/7 ULA
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return false;  // fe80::/10 link-local
        if (b[0] == 0xFF) return false;                           // ff00::/8 multicast
        return true;
    }
    return false;
}

bool CidrMatches(const CidrEntry& cidr, const NormalizedIp& ip) noexcept {
    if (cidr.ip.family != ip.family || !ip.valid()) {
        return false;
    }
    const size_t full_bytes = cidr.prefix_len / 8u;
    const uint8_t rem_bits = static_cast<uint8_t>(cidr.prefix_len % 8u);
    if (full_bytes > 0 && std::memcmp(cidr.ip.bytes.data(), ip.bytes.data(), full_bytes) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
        if ((cidr.ip.bytes[full_bytes] & mask) != (ip.bytes[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

const char* ModeToString(GuardMode m) noexcept {
    return (m == GuardMode::Enforce) ? "enforce" : "observe";
}

const char* LogLevelToString(LogLevel l) noexcept {
    switch (l) {
        case LogLevel::A: return "A";
        case LogLevel::B: return "B";
        case LogLevel::C: return "C";
    }
    return "A";
}

bool ParseLogLevel(std::string_view s, LogLevel& out) noexcept {
    if (s == "A" || s == "a") { out = LogLevel::A; return true; }
    if (s == "B" || s == "b") { out = LogLevel::B; return true; }
    if (s == "C" || s == "c") { out = LogLevel::C; return true; }
    return false;
}

uint64_t QueryOwnPrivateCommitBytes() noexcept {
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    if (::GetProcessMemoryInfo(::GetCurrentProcess(),
                               reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc),
                               sizeof(pmc))) {
        return static_cast<uint64_t>(pmc.PrivateUsage);
    }
    return 0;
}

} // namespace npcguard
