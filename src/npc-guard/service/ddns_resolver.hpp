#pragma once

#include "../common/types.hpp"

#include <string>
#include <vector>

namespace npcguard {

// Low-frequency DDNS A/AAAA resolver. Zero network requests when domains is empty.
std::vector<CidrEntry> ResolveDdnsWhitelist(const std::vector<std::string>& domains,
                                            std::vector<std::string>& warnings_out);

} // namespace npcguard
