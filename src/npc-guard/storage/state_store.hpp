#pragma once

#include "../common/types.hpp"

#include <string>
#include <vector>

namespace npcguard {

struct ConfigValidationResult {
    bool valid = false;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

// Config file loader, validator, and saver (npc-guard.json)
ConfigValidationResult LoadAndValidateConfig(const std::wstring& path, GuardConfig& out_cfg);
ConfigValidationResult ValidateConfigJsonObject(const std::string& json_text, GuardConfig& base_and_out_cfg);
std::string SerializeConfigJson(const GuardConfig& cfg);
bool SaveConfigAtomic(const std::wstring& path, const GuardConfig& cfg, std::string& err_out, bool* out_retried = nullptr);

// Crash-consistent UTC atomic state persistence (temp -> FlushFileBuffers -> MoveFileExW)
bool SaveStateAtomic(const std::wstring& path, const PersistedState& state, std::string& err_out, bool* out_retried = nullptr);
bool LoadState(const std::wstring& path, PersistedState& out_state, bool& existed, std::string& err_out);

} // namespace npcguard
