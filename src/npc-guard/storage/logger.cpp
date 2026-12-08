#include "logger.hpp"

#include <algorithm>
#include <vector>

namespace npcguard {
namespace {
struct LogFile {
    std::wstring path;
    uint64_t modified;
    uint64_t size;
};

uint64_t FileTimeValue(const FILETIME& time) {
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

bool SafeDirectory(const std::wstring& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}
}

void GuardLogger::Initialize(const std::wstring& dir, LogLevel level,
                             uint32_t days, uint32_t mib) {
    std::lock_guard<std::mutex> lock(mu_);
    log_dir_ = dir;
    active_level_ = level;
    retention_days_ = days;
    max_total_mib_ = mib;
    CreateDirectoryW(log_dir_.c_str(), nullptr);
}

void GuardLogger::UpdatePolicy(LogLevel level, uint32_t days, uint32_t mib) {
    std::lock_guard<std::mutex> lock(mu_);
    active_level_ = level;
    retention_days_ = days;
    max_total_mib_ = mib;
}

void GuardLogger::Log(LogLevel level, const std::string& category, const std::string& message) {
    std::lock_guard<std::mutex> lock(mu_);
    if (level > active_level_ || !SafeDirectory(log_dir_)) return;
    SYSTEMTIME now{};
    GetSystemTime(&now);
    wchar_t name[64]{};
    swprintf_s(name, L"\\npc-guard-%04u-%02u-%02u.log", now.wYear, now.wMonth, now.wDay);
    const std::wstring path = log_dir_ + name;
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return;
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    const std::string line = "{\"time\":\"" + FormatUtcIso8601(QueryUtcEpochSec()) +
        "\",\"level\":\"" + LogLevelToString(level) + "\",\"category\":\"" + JsonEscape(category) +
        "\",\"message\":\"" + JsonEscape(message) + "\"}\n";
    DWORD written = 0;
    if (line.size() <= MAXDWORD) WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    CloseHandle(file);
    if (++writes_since_cleanup_ >= 128) {
        writes_since_cleanup_ = 0;
        EnforceRetentionLocked();
    }
}

void GuardLogger::EnforceRetention() {
    std::lock_guard<std::mutex> lock(mu_);
    EnforceRetentionLocked();
}

void GuardLogger::EnforceRetentionLocked() {
    if (!SafeDirectory(log_dir_)) return;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((log_dir_ + L"\\npc-guard-*.log").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    std::vector<LogFile> files;
    do {
        if (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        files.push_back({log_dir_ + L"\\" + data.cFileName, FileTimeValue(data.ftLastWriteTime),
                         (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow});
    } while (FindNextFileW(find, &data));
    FindClose(find);
    std::sort(files.begin(), files.end(), [](const LogFile& a, const LogFile& b) { return a.modified < b.modified; });
    FILETIME current{};
    GetSystemTimeAsFileTime(&current);
    const uint64_t now = FileTimeValue(current);
    const uint64_t age = static_cast<uint64_t>(retention_days_) * 86400ULL * 10000000ULL;
    uint64_t total = 0;
    for (const auto& f : files) total += f.size;
    for (size_t i = 0; i < files.size(); ++i) {
        const auto& f = files[i];
        const bool expired = now > f.modified && now - f.modified > age;
        const bool over = total > static_cast<uint64_t>(max_total_mib_) * 1024 * 1024;
        if (!expired && (!over || i + 1 == files.size())) continue;
        const DWORD attr = GetFileAttributesW(f.path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
            SafeDirectory(log_dir_) && DeleteFileW(f.path.c_str())) total -= f.size;
    }
}
} // namespace npcguard
