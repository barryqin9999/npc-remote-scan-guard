#pragma once

#include "../common/types.hpp"

#include <string>

namespace npcguard {

// Runs npc-guard as a Windows SCM service (non-interactive).
ExitCode RunAsScmService(const std::wstring& config_path);

// Runs npc-guard in foreground console mode (for sandbox/dev testing).
ExitCode RunConsoleDaemon(const std::wstring& config_path);

// Installs or uninstalls the NpcGuard Windows service.
ExitCode InstallWindowsService(const std::wstring& config_path, bool json_output);
ExitCode UninstallWindowsService(bool json_output);

} // namespace npcguard
