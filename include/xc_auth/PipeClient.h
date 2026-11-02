#pragma once

#include <Windows.h>

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

namespace xc::auth {

class PipeClient final {
public:
    using ConnectedCallback = std::function<void()>;
    using MessageCallback = std::function<void(const std::string&)>;
    using DisconnectedCallback = std::function<void(DWORD)>;

    PipeClient() = default;
    ~PipeClient();
    PipeClient(const PipeClient&) = delete;
    PipeClient& operator=(const PipeClient&) = delete;

    bool Start(std::wstring pipeName, ConnectedCallback connected,
        MessageCallback message, DisconnectedCallback disconnected);
    void Stop();
    bool Send(const std::string& message);
    bool Connected() const { return connected_.load(); }
    bool WorkerStopped() const { return workerStopped_.load(); }

private:
    void Worker();
    bool ReadMessage(std::string& message);
    void ClosePipe();

    std::wstring pipeName_;
    ConnectedCallback connectedCallback_;
    MessageCallback messageCallback_;
    DisconnectedCallback disconnectedCallback_;
    std::atomic<bool> running_{false};
    std::atomic<bool> connected_{false};
    std::atomic<bool> workerStopped_{true};
    std::thread worker_;
    std::mutex pipeMutex_;
    std::mutex writeMutex_;
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
};

} // namespace xc::auth
