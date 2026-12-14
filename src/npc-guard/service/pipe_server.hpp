#pragma once

#include "../common/types.hpp"
#include "../engine/guard_engine.hpp"
#include "../storage/logger.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace npcguard {

struct PipeRequest {
    std::string cmd;
    std::string raw_args_json;
    std::string req_id;
};

struct PipeResponse {
    bool ok = false;
    ExitCode code = ExitCode::RuntimeError;
    std::string error;
    std::string data_json = "{}";
};

class AdminPipeServer {
public:
    using ReloadCallback = std::function<bool(std::string& err_out)>;
    using SaveConfigCallback = std::function<bool(std::string& err_out)>;

    AdminPipeServer(GuardEngine& engine, GuardLogger& logger,
                    ReloadCallback on_reload, SaveConfigCallback on_save_cfg);
    ~AdminPipeServer();

    AdminPipeServer(const AdminPipeServer&) = delete;
    AdminPipeServer& operator=(const AdminPipeServer&) = delete;

    bool Start(const std::wstring& pipe_suffix, bool sandbox_mode, std::string& err_out);
    void Stop() noexcept;

private:
    void ServerLoop();
    PipeResponse HandleRequest(const std::string& request_json);

    GuardEngine& engine_;
    GuardLogger& logger_;
    ReloadCallback on_reload_;
    SaveConfigCallback on_save_cfg_;

    std::wstring pipe_name_;
    bool has_suffix_ = false;
    bool sandbox_mode_ = false;
    std::atomic<bool> running_{false};
    HANDLE stop_event_ = nullptr;
    HANDLE active_pipe_ = INVALID_HANDLE_VALUE;
    std::mutex pipe_mutex_;
    std::thread worker_;
};

// Client helper used by CLI to send one length-prefixed JSON request to the admin pipe.
ExitCode SendPipeRequest(const std::wstring& pipe_suffix,
                         const std::string& request_json,
                         std::string& response_json_out,
                         std::string& err_out);

} // namespace npcguard
