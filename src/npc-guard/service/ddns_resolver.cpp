#include "ddns_resolver.hpp"

#include <algorithm>

namespace npcguard {

std::vector<CidrEntry> ResolveDdnsWhitelist(const std::vector<std::string>& domains,
                                            std::vector<std::string>& warnings_out) {
    std::vector<CidrEntry> result;
    if (domains.empty()) return result;
    WSADATA data{};
    const int startup = WSAStartup(MAKEWORD(2, 2), &data);
    if (startup != 0) {
        warnings_out.push_back("WSAStartup failed: " + std::to_string(startup));
        return result;
    }
    for (const auto& domain : domains) {
        const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, domain.data(),
                                               static_cast<int>(domain.size()), nullptr, 0);
        if (count <= 0) {
            warnings_out.push_back("Invalid domain: " + domain);
            continue;
        }
        std::wstring wide(static_cast<size_t>(count), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, domain.data(),
                                static_cast<int>(domain.size()), wide.data(), count) != count) {
            warnings_out.push_back("Invalid domain: " + domain);
            continue;
        }
        ADDRINFOW hints{};
        hints.ai_family = AF_UNSPEC;
        ADDRINFOW* addresses = nullptr;
        const int error = GetAddrInfoW(wide.c_str(), nullptr, &hints, &addresses);
        if (error != 0) {
            warnings_out.push_back("DNS lookup failed for " + domain + ": " + std::to_string(error));
            continue;
        }
        for (const ADDRINFOW* p = addresses; p != nullptr; p = p->ai_next) {
            CidrEntry entry{};
            if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in)) {
                entry.ip.family = NPC_GUARD_AF_IPV4;
                entry.prefix_len = 32;
                const auto* address = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
                std::memcpy(entry.ip.bytes.data(), &address->sin_addr, 4);
            } else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(sockaddr_in6)) {
                entry.ip.family = NPC_GUARD_AF_IPV6;
                entry.prefix_len = 128;
                const auto* address = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
                std::memcpy(entry.ip.bytes.data(), &address->sin6_addr, 16);
            } else {
                continue;
            }
            result.push_back(entry);
        }
        FreeAddrInfoW(addresses);
    }
    WSACleanup();
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

} // namespace npcguard
